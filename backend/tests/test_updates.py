"""The notice of a new release (app/updates.py). GitHub is always faked."""
import httpx
import pytest
from fastapi.testclient import TestClient

from app import config, updates
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(updates, "_latest", None)
    monkeypatch.setattr(updates, "_next_check", 0.0)
    monkeypatch.setattr(updates, "__version__", "1.12.0")
    monkeypatch.setattr(config, "UPDATE_CHECK", True)


@pytest.fixture
def github(monkeypatch):
    """Answers in ``reply``, requests received in ``calls``."""
    class Fake:
        reply: object = {"tag_name": "v1.13.0"}
        status = 200
        calls: list = []

    fake = Fake()
    fake.calls = []

    def get(url, **kwargs):
        fake.calls.append((url, kwargs))
        if isinstance(fake.reply, Exception):
            raise fake.reply
        return httpx.Response(fake.status, json=fake.reply, request=httpx.Request("GET", url))

    monkeypatch.setattr(updates.httpx, "get", get)
    return fake


def ask() -> dict:
    response = client.get("/health/update")  # no token, like /health
    assert response.status_code == 200
    return response.json()


def test_newer_release_is_announced(github):
    assert ask() == {
        "enabled": True,
        "current": "1.12.0",
        "newer": "1.13.0",
        "url": "https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.13.0",
    }


@pytest.mark.parametrize("tag", ["v1.12.0", "v1.9.9", "v0.99.0"])
def test_same_or_older_release_says_nothing(github, tag):
    github.reply = {"tag_name": tag}
    assert ask()["newer"] is None


def test_versions_compare_as_numbers(github, monkeypatch):
    monkeypatch.setattr(updates, "__version__", "1.9.0")
    github.reply = {"tag_name": "v1.10.0"}
    assert ask()["newer"] == "1.10.0"


@pytest.mark.parametrize("reply", [
    {"tag_name": "v1.13.0-rc1"},
    {"tag_name": "v1.13.0/../../evil"},
    {"tag_name": "v1.13.0\n"},
    {"tag_name": None},
    {"html_url": "https://evil.example"},
    ["v1.13.0"],
    httpx.ConnectError("no route"),
    httpx.ReadTimeout("slow"),
])
def test_odd_answers_and_failures_are_silent(github, reply):
    github.reply = reply
    assert ask() == {"enabled": True, "current": "1.12.0", "newer": None, "url": None}


def test_github_error_status_is_silent(github):
    github.status = 403
    assert ask()["newer"] is None


def test_asks_once_a_day(github, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(updates.time, "monotonic", lambda: clock[0])
    ask()
    clock[0] += 23 * 3600
    ask()
    assert len(github.calls) == 1
    clock[0] += 2 * 3600
    ask()
    assert len(github.calls) == 2


def test_a_failure_is_not_retried_at_once_and_keeps_the_last_answer(github, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(updates.time, "monotonic", lambda: clock[0])
    ask()
    clock[0] += 25 * 3600
    github.reply = httpx.ConnectError("no route")
    assert ask()["newer"] == "1.13.0"
    ask()
    assert len(github.calls) == 2


def test_request_carries_nothing_about_the_install(github):
    ask()
    url, kwargs = github.calls[0]
    assert url == "https://api.github.com/repos/sebaandrada-cell/PcapAnalyzer/releases/latest"
    assert "1.12.0" not in repr(kwargs)
    assert set(kwargs) == {"headers", "timeout", "follow_redirects"}


def test_turned_off_asks_nobody(github, monkeypatch):
    monkeypatch.setattr(config, "UPDATE_CHECK", False)
    assert ask() == {"enabled": False, "current": "1.12.0", "newer": None, "url": None}
    assert github.calls == []
