"""AI layer tests with a mocked Anthropic client (no network calls)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app.llm import client as llm_client
from app.llm import service
from app.llm.context import MAX_ISSUES, build_llm_context
from app.models import (
    AnalysisResult,
    Conversations,
    FileInfo,
    Issue,
    Meta,
    ProtocolStat,
    Summary,
    TcpConversation,
    TimeSeriesPoint,
    TopTalker,
)


def make_analysis(issue_count: int = 2) -> AnalysisResult:
    conv = TcpConversation(
        stream_id=0, src="10.0.0.1", src_port=34567, dst="10.0.0.2", dst_port=80,
        packets=8, bytes=723, bytes_src_to_dst=561, bytes_dst_to_src=162,
        start_time_epoch=0.0, end_time_epoch=0.5, duration_seconds=0.5,
        retransmissions=2, retransmission_pct=25.0, zero_window_events=1,
        mss_client=None, mss_server=None, handshake_rtt_ms=10.0,
    )
    issues = [
        Issue(id="issue-%d" % i, type="tcp_retransmissions", severity="critical",
              title="Issue %d" % i, detail="detail", conversation=None, evidence={})
        for i in range(issue_count)
    ]
    return AnalysisResult(
        file=FileInfo(name="sample.pcap", size_bytes=1000),
        summary=Summary(packets=20, bytes=1570, duration_seconds=5.0,
                        conversations=6, avg_packets_per_second=4.0,
                        avg_bytes_per_second=314.0),
        protocols=[ProtocolStat(protocol="tcp", packets=12, bytes=900,
                                packet_pct=60.0, bytes_pct=57.3)],
        time_series=[TimeSeriesPoint(t=0, packets=8, bytes=723, retransmissions=2)],
        conversations=Conversations(
            tcp=[conv], udp=[],
            top_talkers=[TopTalker(address="10.0.0.1", packets=10, bytes_sent=1000,
                                   bytes_received=500, bytes_total=1500)],
        ),
        tunnels=[],
        issues=issues,
        meta=Meta(engine_version="0.1.0", tshark_version="TShark 4.6.6",
                  analysis_duration_ms=100),
    )


class FakeMessages:
    def __init__(self, text: str, stop_reason: str = "end_turn"):
        self.text = text
        self.stop_reason = stop_reason
        self.last_kwargs = None

    def create(self, **kwargs):
        self.last_kwargs = kwargs
        return SimpleNamespace(
            stop_reason=self.stop_reason,
            model=kwargs["model"],
            content=[SimpleNamespace(type="text", text=self.text)],
            usage=SimpleNamespace(input_tokens=100, output_tokens=50),
        )


def fake_client(text: str, stop_reason: str = "end_turn"):
    return SimpleNamespace(messages=FakeMessages(text, stop_reason))


@pytest.fixture(autouse=True)
def reset_llm_client():
    llm_client.reset_client()
    yield
    llm_client.reset_client()


class TestContext:
    def test_caps_issue_count(self):
        context = build_llm_context(make_analysis(issue_count=MAX_ISSUES + 5))
        assert len(context["issues"]) == MAX_ISSUES
        assert context["issues_truncated"] == 5

    def test_includes_key_sections(self):
        context = build_llm_context(make_analysis())
        assert context["summary"]["packets"] == 20
        assert context["summary"]["total_retransmissions"] == 2
        assert context["tcp_conversations"][0]["stream_id"] == 0
        assert context["issues"][0]["id"] == "issue-0"


class TestDiagnose:
    def test_returns_text_and_usage(self, monkeypatch):
        fake = fake_client("**Qué está pasando**: retransmisiones altas.")
        monkeypatch.setattr(service, "_require_client", lambda: fake)
        result = service.diagnose(make_analysis())
        assert "retransmisiones" in result["diagnosis"]
        assert result["usage"]["output_tokens"] == 50
        kwargs = fake.messages.last_kwargs
        assert kwargs["thinking"] == {"type": "adaptive"}
        assert "output_config" not in kwargs
        assert "sample.pcap" in kwargs["messages"][0]["content"]

    def test_refusal_maps_to_service_error(self, monkeypatch):
        fake = fake_client("", stop_reason="refusal")
        monkeypatch.setattr(service, "_require_client", lambda: fake)
        with pytest.raises(service.AIServiceError):
            service.diagnose(make_analysis())


class TestTranslateQuery:
    def test_parses_structured_output_and_filters_matches(self, monkeypatch):
        payload = json.dumps({
            "filter": "tcp.analysis.retransmission && ip.addr == 10.0.0.2",
            "explanation": "Retransmisiones hacia 10.0.0.2",
            "matched_tcp_streams": [0, 99],       # 99 does not exist
            "matched_issue_ids": ["issue-0", "bogus"],
        })
        fake = fake_client(payload)
        monkeypatch.setattr(service, "_require_client", lambda: fake)
        result = service.translate_query("conexiones con retransmisiones", make_analysis())
        assert result["filter"].startswith("tcp.analysis.retransmission")
        assert result["matched_tcp_streams"] == [0]      # invented ids dropped
        assert result["matched_issue_ids"] == ["issue-0"]
        assert fake.messages.last_kwargs["output_config"]["format"]["type"] == "json_schema"

    def test_unparseable_output_raises(self, monkeypatch):
        fake = fake_client("not json")
        monkeypatch.setattr(service, "_require_client", lambda: fake)
        with pytest.raises(service.AIServiceError):
            service.translate_query("algo", make_analysis())


class TestEndpoints:
    def test_diagnose_503_without_credentials(self, client, monkeypatch):
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
        monkeypatch.setattr(llm_client, "get_client", lambda: None)
        response = client.post(
            "/diagnose", json={"analysis": make_analysis().model_dump()}
        )
        assert response.status_code == 503
        assert "ANTHROPIC_API_KEY" in response.json()["detail"]

    def test_diagnose_endpoint_with_fake_client(self, client, monkeypatch):
        fake = fake_client("**Qué está pasando**: todo bien.")
        monkeypatch.setattr(service, "_require_client", lambda: fake)
        response = client.post(
            "/diagnose", json={"analysis": make_analysis().model_dump()}
        )
        assert response.status_code == 200
        assert response.json()["diagnosis"].startswith("**Qué está pasando**")

    def test_endpoint_charges_the_euro_budget_and_refuses_once_spent(self, client, monkeypatch):
        from app import config, guards

        budget = guards.DailyBudget()
        monkeypatch.setattr(guards, "llm_budget", budget)
        monkeypatch.setattr(service, "llm_budget", budget)
        monkeypatch.setattr("app.llm.router.llm_budget", budget)
        monkeypatch.setattr(config, "EUR_PER_USD", 1.0)
        monkeypatch.setattr(config, "LLM_MAX_EUR_PER_DAY", 0.001)  # one call: 0.0014 USD
        monkeypatch.setattr(service, "_require_client", lambda: fake_client("ok"))
        body = {"analysis": make_analysis().model_dump()}
        assert client.post("/diagnose", json=body).status_code == 200
        assert sum(budget._eur_per_principal.values()) == pytest.approx(0.0014)
        assert client.post("/diagnose", json=body).status_code == 429

    def test_query_endpoint_with_fake_client(self, client, monkeypatch):
        payload = json.dumps({
            "filter": "dns", "explanation": "Tráfico DNS",
            "matched_tcp_streams": [], "matched_issue_ids": [],
        })
        fake = fake_client(payload)
        monkeypatch.setattr(service, "_require_client", lambda: fake)
        response = client.post(
            "/query",
            json={"question": "muéstrame el DNS",
                  "analysis": make_analysis().model_dump()},
        )
        assert response.status_code == 200
        assert response.json()["filter"] == "dns"

    def test_query_validates_question_length(self, client):
        response = client.post(
            "/query", json={"question": "ab", "analysis": make_analysis().model_dump()}
        )
        assert response.status_code == 422

    def test_health_reports_ai_availability(self, client, monkeypatch):
        monkeypatch.setattr(llm_client, "get_client", lambda: None)
        data = client.get("/health").json()
        assert data["ai"]["available"] is False
        assert data["ai"]["hint"]


class TestConfigIntent:
    def test_keeps_only_known_fields_of_the_chosen_template(self, client, monkeypatch):
        payload = json.dumps({"template": "publish", "values": [
            {"field": "extIp", "value": "203.0.113.10"},
            {"field": "intIp", "value": "10.0.0.5"},
            {"field": "psk", "value": "secret"},
            {"field": "extPort", "value": "x" * 300},
        ]})
        fake = fake_client(payload)
        monkeypatch.setattr(service, "_require_client", lambda: fake)
        response = client.post("/ai/config-intent", json={
            "text": "publica 10.0.0.5:443 en 203.0.113.10", "vendor": "fortios",
            "names": {"interfaces": ["wan1", "internal"]},
        })
        assert response.status_code == 200
        body = response.json()
        assert body["template"] == "publish"
        assert body["values"] == {"extIp": "203.0.113.10", "intIp": "10.0.0.5"}
        sent = fake.messages.last_kwargs
        assert "FortiOS" in sent["system"]
        assert "wan1" in sent["messages"][0]["content"]

    def test_none_template_gives_no_fields(self, client, monkeypatch):
        fake = fake_client(json.dumps({"template": "none", "values": [{"field": "name", "value": "x"}]}))
        monkeypatch.setattr(service, "_require_client", lambda: fake)
        response = client.post("/ai/config-intent", json={"text": "hola qué tal", "vendor": "panos"})
        assert response.json()["template"] is None
        assert response.json()["values"] == {}

    def test_503_without_credentials_and_validation(self, client, monkeypatch):
        monkeypatch.setattr(llm_client, "get_client", lambda: None)
        response = client.post("/ai/config-intent", json={"text": "vlan 20", "vendor": "fortios"})
        assert response.status_code == 503
        assert client.post("/ai/config-intent", json={"text": "vlan 20", "vendor": "cisco"}).status_code == 422


class TestLocalAI:
    """Diagnosis with an Ollama server (LLM_LOCAL_URL), without network."""

    @pytest.fixture
    def ollama(self, monkeypatch):
        import httpx

        from app import config
        from app.llm import local

        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")  # must not be used
        monkeypatch.setattr(config, "LLM_LOCAL_URL", "http://ollama.test:11434")
        monkeypatch.setattr(config, "LLM_LOCAL_MODEL", "qwen3.5:9b")
        monkeypatch.setattr(config, "LLM_LOCAL_CONTEXT", 8192)
        state = SimpleNamespace(requests=[], reply=httpx.Response(200, json={
            "message": {"content": " **Qué está pasando**: pérdidas. "}, "done_reason": "stop",
            "prompt_eval_count": 1200, "eval_count": 300}))

        def handler(request):
            state.requests.append(request)
            if isinstance(state.reply, Exception):
                raise state.reply
            return state.reply

        monkeypatch.setattr(local, "_client", lambda: httpx.Client(transport=httpx.MockTransport(handler)))
        return state

    def post(self, client, path="/diagnose", **extra):
        return client.post(path, json={"analysis": make_analysis().model_dump(), **extra})

    def test_diagnosis_runs_on_the_local_server(self, client, ollama):
        response = self.post(client)
        assert response.status_code == 200
        assert response.json() == {
            "diagnosis": "**Qué está pasando**: pérdidas.", "model": "qwen3.5:9b",
            "usage": {"input_tokens": 1200, "output_tokens": 300}}
        request, = ollama.requests
        assert str(request.url) == "http://ollama.test:11434/api/chat"
        assert "sk-ant-test" not in str(request.headers)
        body = json.loads(request.content)
        assert body["think"] is False and body["truncate"] is False
        assert body["options"]["num_ctx"] == 8192
        assert "sample.pcap" in body["messages"][1]["content"]

    def test_costs_nothing_against_the_euro_budget(self, client, ollama, monkeypatch):
        from app import config, guards

        budget = guards.DailyBudget()
        monkeypatch.setattr(service, "llm_budget", budget)
        monkeypatch.setattr("app.llm.router.llm_budget", budget)
        monkeypatch.setattr(config, "LLM_MAX_EUR_PER_DAY", 0.000001)
        assert [self.post(client).status_code for _ in range(2)] == [200, 200]
        assert budget._eur_global == 0

    def test_nothing_reaches_anthropic_even_with_a_key(self, client, ollama):
        assert llm_client.get_client() is None
        response = self.post(client, "/query", question="retransmisiones")
        assert response.status_code == 503 and "IA local" in response.json()["detail"]
        assert ollama.requests == []
        assert client.get("/health").json()["ai"] == {
            "available": True, "model": "qwen3.5:9b", "local": True,
            "hint": response.json()["detail"]}

    def test_demo_mode_still_wins(self, client, ollama, monkeypatch):
        from app import config

        monkeypatch.setattr(config, "LLM_DEMO", True)
        assert self.post(client).json()["model"] != "qwen3.5:9b"
        assert ollama.requests == []
        assert client.get("/health").json()["ai"]["local"] is False

    @pytest.mark.parametrize("status, body, code, words", [
        (404, {"error": "model 'x' not found"}, 502, "ollama pull qwen3.5:9b"),
        (400, {"error": "request (6029 tokens) exceeds the available context size"}, 502, "LLM_LOCAL_CONTEXT"),
        (500, {"error": "unexpected EOF"}, 502, "500"),
        (200, {"unexpected": 1}, 502, "Ollama"),
        (200, ["not an object"], 502, "Ollama"),
        (200, {"message": {"content": ""}}, 502, "no devolvió texto"),
        (200, {"message": {"content": "a"}, "done_reason": "length"}, 502, "truncó"),
    ])
    def test_bad_answers_say_what_to_do(self, client, ollama, status, body, code, words):
        import httpx

        ollama.reply = httpx.Response(status, json=body)
        response = self.post(client)
        assert response.status_code == code
        assert words in response.json()["detail"]

    def test_connection_problems(self, client, ollama):
        import httpx

        ollama.reply = httpx.ConnectError("refused")
        response = self.post(client)
        assert response.status_code == 503 and "Ollama" in response.json()["detail"]
        ollama.reply = httpx.ReadTimeout("slow")
        response = self.post(client)
        assert response.status_code == 504 and "LLM_LOCAL_TIMEOUT_S" in response.json()["detail"]

    def test_one_diagnosis_at_a_time(self, client, ollama):
        from app.llm import local

        with local._running:
            assert self.post(client).status_code == 409
        assert self.post(client).status_code == 200  # the lock is free again

    def test_real_client_ignores_the_proxy_and_redirects(self):
        from app.llm import local

        with local._client() as http:
            assert http.trust_env is False and http.follow_redirects is False

    def test_url_is_validated(self):
        from app import config

        assert config.parse_local_url(" http://localhost:11434/ ") == "http://localhost:11434"
        assert config.parse_local_url("") == ""
        with pytest.raises(ValueError, match="LLM_LOCAL_URL"):
            config.parse_local_url("localhost:11434")
