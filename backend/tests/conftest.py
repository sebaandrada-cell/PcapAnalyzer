from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from tests.pcap_builder import write_pcap  # noqa: E402

SAMPLE_PCAP = BACKEND_DIR / "tests" / "fixtures" / "sample.pcap"


@pytest.fixture(autouse=True)
def _no_demo_mode(monkeypatch):
    """Tests must not depend on the developer's local backend/.env."""
    from app import config

    monkeypatch.setattr(config, "LLM_DEMO", False)
    monkeypatch.setattr(config, "LLM_LOCAL_URL", "")


@pytest.fixture(autouse=True)
def _relaxed_ip_guards(monkeypatch):
    """Every test shares one client IP; keep the per-IP/daily guards out of the way."""
    from app import config, guards

    monkeypatch.setattr(config, "IP_MAX_REQUESTS_PER_MINUTE", 0)
    monkeypatch.setattr(config, "IP_MAX_UPLOADS_PER_MINUTE", 0)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_DAY", 0)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_DAY_GLOBAL", 0)
    monkeypatch.setattr(config, "LLM_MAX_EUR_PER_DAY", 0)
    monkeypatch.setattr(config, "LLM_MAX_EUR_PER_DAY_GLOBAL", 0)
    guards.ip_limiter._hits.clear()


@pytest.fixture(scope="session")
def sample_pcap() -> Path:
    """Deterministic sample capture, regenerated on every test run."""
    SAMPLE_PCAP.parent.mkdir(parents=True, exist_ok=True)
    # Written aside and renamed: parallel runs (pytest-xdist) share the file.
    partial = SAMPLE_PCAP.with_suffix(".%d.tmp" % os.getpid())
    write_pcap(str(partial))
    os.replace(partial, SAMPLE_PCAP)
    return SAMPLE_PCAP


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from app import config
    from app.main import app

    config.AUTH_MODE = "token"
    config.SUPABASE_ENABLED = False
    config.API_TOKENS = ["test-token"]
    config.API_MAX_REQUESTS_PER_MINUTE = 10000
    with TestClient(app, headers={"Authorization": "Bearer test-token"}) as test_client:
        yield test_client
