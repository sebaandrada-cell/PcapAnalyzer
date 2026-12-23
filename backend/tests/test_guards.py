import pytest
from fastapi import HTTPException

from app import config
from app.guards import DailyBudget, IpRateLimiter, client_ip


def test_ip_limiter_blocks_after_limit():
    limiter = IpRateLimiter()
    for _ in range(3):
        limiter.check("1.2.3.4", 3)
    with pytest.raises(HTTPException) as exc:
        limiter.check("1.2.3.4", 3)
    assert exc.value.status_code == 429
    limiter.check("5.6.7.8", 3)  # other IPs unaffected


def test_daily_budget_caps_per_principal_and_global(monkeypatch):
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_DAY", 2)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_DAY_GLOBAL", 3)
    budget = DailyBudget()
    budget.consume("a")
    budget.consume("a")
    with pytest.raises(HTTPException):
        budget.consume("a")
    budget.consume("b")
    with pytest.raises(HTTPException):
        budget.consume("c")


def test_daily_budget_caps_spending_in_euros(monkeypatch):
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_DAY", 0)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_DAY_GLOBAL", 0)
    monkeypatch.setattr(config, "LLM_MAX_EUR_PER_DAY", 1.0)
    monkeypatch.setattr(config, "LLM_MAX_EUR_PER_DAY_GLOBAL", 1.5)
    monkeypatch.setattr(config, "EUR_PER_USD", 1.0)
    budget = DailyBudget()
    call = {"output_tokens": 30_000}  # Opus 5.5: 0.60 USD
    budget.consume("a")
    budget.charge("a", call, "claude-opus-5-5")
    assert budget.spent_eur("a") == pytest.approx(0.6) and not budget.exhausted("a")
    budget.consume("a")  # 0.60 < 1.00: the next question still runs
    budget.charge("a", call, "claude-opus-5-5")
    assert budget.exhausted("a")
    with pytest.raises(HTTPException) as exc:
        budget.consume("a")
    assert exc.value.status_code == 429 and "1.00" in exc.value.detail
    # Another principal has its own budget until the global one runs out.
    budget.consume("b")
    budget.charge("b", call, "claude-opus-5-5")  # global: 1.80 >= 1.50
    with pytest.raises(HTTPException):
        budget.consume("c")


def test_daily_budget_resets_the_next_day(monkeypatch):
    monkeypatch.setattr(config, "LLM_MAX_EUR_PER_DAY", 0.1)
    budget = DailyBudget()
    budget.charge("a", {"output_tokens": 1_000_000}, "claude-opus-5-5")
    assert budget.exhausted("a")
    budget._day -= 1
    budget.consume("a")
    assert budget.spent_eur("a") == 0


def test_middleware_throttles_by_ip_and_caps_body(client, monkeypatch):
    monkeypatch.setattr(config, "IP_MAX_REQUESTS_PER_MINUTE", 2)
    assert client.get("/health").status_code == 200
    assert client.get("/health").status_code == 200
    assert client.get("/health").status_code == 429


def test_oversized_declared_body_rejected(client):
    response = client.post(
        "/diagnose", content=b"x", headers={"Content-Length": str(100 * 1024 * 1024)}
    )
    assert response.status_code == 413


class _Req:
    def __init__(self, xff=None, host="10.0.0.9"):
        self.headers = {"x-forwarded-for": xff} if xff is not None else {}
        self.client = type("C", (), {"host": host})()


def test_client_ip_default_takes_last_entry(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXY_HOPS", 0)
    assert client_ip(_Req("1.1.1.1, 2.2.2.2")) == "2.2.2.2"


def test_client_ip_behind_cloudflare_and_render(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXY_HOPS", 2)
    real = "80.103.212.148, 104.22.136.105, 10.30.225.224"
    assert client_ip(_Req(real)) == "80.103.212.148"
    # A client-supplied prefix cannot override the address Cloudflare saw.
    spoofed = "6.6.6.6, " + real
    assert client_ip(_Req(spoofed)) == "80.103.212.148"


def test_client_ip_short_header_falls_back_to_rightmost(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXY_HOPS", 2)
    assert client_ip(_Req("9.9.9.9")) == "9.9.9.9"
    assert client_ip(_Req(None, host="10.1.1.1")) == "10.1.1.1"


def test_client_ip_ignores_forwarded_for_from_untrusted_peer(monkeypatch):
    # A client that reaches the backend directly (no proxy in between) sends
    # its own X-Forwarded-For: it must not choose its rate-limit bucket.
    monkeypatch.setattr(config, "TRUSTED_PROXY_HOPS", 0)
    assert client_ip(_Req("1.2.3.4", host="203.0.113.7")) == "203.0.113.7"
    assert client_ip(_Req("1.2.3.4", host="2001:db8::7")) == "2001:db8::7"
    # Non-IP peers (Starlette's TestClient, a missing client) are never trusted.
    assert client_ip(_Req("1.2.3.4", host="testclient")) == "testclient"


def test_client_ip_trusts_forwarded_for_from_configured_proxies(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXY_HOPS", 0)
    monkeypatch.setattr(config, "TRUSTED_PROXIES", "198.51.100.10, 2001:db8:1::/48")
    assert client_ip(_Req("1.1.1.1, 2.2.2.2", host="198.51.100.10")) == "2.2.2.2"
    assert client_ip(_Req("1.1.1.1", host="2001:db8:1::5")) == "1.1.1.1"
    # The default private ranges no longer apply once the setting is replaced.
    assert client_ip(_Req("1.1.1.1", host="10.0.0.9")) == "10.0.0.9"
    monkeypatch.setattr(config, "TRUSTED_PROXIES", "*")
    assert client_ip(_Req("1.1.1.1", host="203.0.113.7")) == "1.1.1.1"


def test_middleware_ignores_spoofed_forwarded_for(client, monkeypatch):
    # Rotating X-Forwarded-For must not reset the limit for a direct client.
    monkeypatch.setattr(config, "IP_MAX_REQUESTS_PER_MINUTE", 2)
    assert client.get("/health", headers={"X-Forwarded-For": "1.1.1.1"}).status_code == 200
    assert client.get("/health", headers={"X-Forwarded-For": "2.2.2.2"}).status_code == 200
    assert client.get("/health", headers={"X-Forwarded-For": "3.3.3.3"}).status_code == 429


def test_invalid_trusted_proxies_fails_at_startup():
    # In a separate interpreter: reloading app.config here would drop the
    # settings other tests rely on.
    import os
    import subprocess
    import sys

    env = dict(os.environ, TRUSTED_PROXIES="10.0.0.0/8,not-an-ip")
    result = subprocess.run([sys.executable, "-c", "import app.config"],
                            env=env, capture_output=True, text=True)
    assert result.returncode != 0
    assert "TRUSTED_PROXIES" in result.stderr
