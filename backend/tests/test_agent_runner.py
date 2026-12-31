"""Agent prompts and the tool-use loop (Anthropic client mocked)."""
from __future__ import annotations

from app.agent import prompts


def test_prompts_are_stable_and_contain_rules():
    assert prompts.agent_system("es") == prompts.agent_system("es")
    for lang in ("es", "en"):
        s = prompts.agent_system(lang)
        assert "capture_overview" in s and "[[pkt:" in s and "[[filter:" in s
        assert "untrusted" in s.lower()
        req = prompts.investigate_request(lang)
        for header in prompts.REPORT_HEADERS[lang]:
            assert header in req
    assert "Spanish" in prompts.agent_system("es") and "English" in prompts.agent_system("en")
    assert prompts.limit_reached_note("en")
    assert prompts.INVESTIGATE_SENTINEL == "__investigate__"


def test_prompt_keeps_unproven_causes_as_hypotheses():
    """A refusal code is not a mechanism: the first test with the real model read a SQL Server
    18456 as a Kerberos/NTLM failure from a badly dissected login packet."""
    system = prompts.agent_system("es")
    assert "A refusal code says what was refused, not why" in system
    assert "failed dissection" in system
    assert "Separate what the capture proves from what you infer" in prompts.investigate_request("es")


# ---- run_turn with a scripted fake client -----------------------------------------
from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402

from app import config  # noqa: E402
from app.agent import runner  # noqa: E402
from app.agent.prompts import INVESTIGATE_SENTINEL  # noqa: E402
from app.sessions import SessionStore  # noqa: E402
from tests.test_llm import make_analysis  # noqa: E402


def _usage(i=100, o=50):
    return SimpleNamespace(input_tokens=i, output_tokens=o, cache_read_input_tokens=0,
                           cache_creation_input_tokens=0)


def _text(t):
    return SimpleNamespace(type="text", text=t)


def _tool(id_, name, inp):
    return SimpleNamespace(type="tool_use", id=id_, name=name, input=inp)


def _msg(content, stop="end_turn"):
    return SimpleNamespace(content=content, stop_reason=stop, usage=_usage(), model="claude-opus-5-5")


class FakeStream:
    def __init__(self, msg):
        self.msg = msg

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    @property
    def text_stream(self):
        for b in self.msg.content:
            if b.type == "text":
                yield b.text

    def get_final_message(self):
        return self.msg


class FakeClient:
    def __init__(self, scripted):
        self.scripted = list(scripted)
        self.calls = []


def make_client(scripted):
    c = FakeClient(scripted)

    def stream(**kwargs):
        c.calls.append(kwargs)
        return FakeStream(c.scripted.pop(0))

    c.beta = SimpleNamespace(messages=SimpleNamespace(stream=stream))
    return c


@pytest.fixture
def session(tmp_path, sample_pcap):
    store = SessionStore(directory=str(tmp_path / "s"))
    s = store.create("tok", str(sample_pcap), "sample.pcap", make_analysis())
    runner.session_store = store  # the runner decrypts through the store
    return s


def test_run_turn_executes_tools_and_persists_complete_turn(session):
    client = make_client([
        _msg([_tool("t1", "protocol_reference", {"topic": "tls"}),
              _tool("t2", "protocol_reference", {"topic": "dns"})], stop="tool_use"),
        _msg([_text("Veredicto: todo bien [[pkt: 1]]")]),
    ])
    events = []
    result = runner.run_turn(session, INVESTIGATE_SENTINEL, "es", "/usr/bin/tshark", events.append, client=client)
    assert result.text.startswith("Veredicto") and result.limited is False
    types = [e.type for e in events]
    assert types.count("tool_start") == 2 and types.count("tool_end") == 2
    assert types[-1] == "done" and "usage" in types
    assert [m["role"] for m in session.messages] == ["user", "assistant", "user", "assistant"]
    assert len(session.messages[2]["content"]) == 2
    assert all(b["type"] == "tool_result" for b in session.messages[2]["content"])
    assert session.usage.questions == 1 and session.usage.input_tokens == 200
    first = client.calls[0]
    assert first["model"] == config.LLM_MODEL and first["fallbacks"] == "default"
    assert first["output_config"]["effort"] == config.AGENT_EFFORT
    # Defaults: 1h on the stable prefix (tools, system), 5m on the conversation tail.
    assert first["system"][0]["cache_control"] == {"type": "ephemeral", "ttl": "1h"}
    assert first["tools"][-1]["cache_control"] == {"type": "ephemeral", "ttl": "1h"}
    assert first["messages"][-1]["content"][-1]["cache_control"] == {"type": "ephemeral"}
    assert "context_management" not in first


def test_run_turn_enforces_tool_cap(session, monkeypatch):
    monkeypatch.setattr(config, "AGENT_MAX_TOOL_CALLS", 2)
    client = make_client([
        _msg([_tool("a", "protocol_reference", {"topic": "tls"})], stop="tool_use"),
        _msg([_tool("b", "protocol_reference", {"topic": "tls"})], stop="tool_use"),
        _msg([_tool("c", "protocol_reference", {"topic": "tls"})], stop="tool_use"),  # 3rd -> not executed
        _msg([_text("cierre")]),
    ])
    result = runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None, client=client)
    assert result.limited is True and result.text == "cierre"
    last = client.calls[-1]
    # The tool set stays (API + cache prefix); the closing call forbids further calls.
    assert len(last["tools"]) == len(client.calls[0]["tools"]) and last["tool_choice"] == {"type": "none"}
    assert last["messages"][-1]["role"] == "system"


def test_run_turn_failure_leaves_history_untouched(session):
    client = make_client([_msg([_tool("a", "protocol_reference", {"topic": "tls"})], stop="tool_use")])
    with pytest.raises(Exception):
        runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None, client=client)
    assert session.messages == [] and session.usage.questions == 0


def test_run_turn_refusal(session):
    from app.llm.service import AIServiceError

    client = make_client([_msg([], stop="refusal")])
    with pytest.raises(AIServiceError):
        runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None, client=client)


def test_run_turn_session_token_cap(session, monkeypatch):
    monkeypatch.setattr(config, "SESSION_MAX_TOKENS", 10)
    session.usage.input_tokens = 20
    with pytest.raises(runner.AgentLimitError):
        runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None, client=make_client([]))


def test_run_turn_compacts_when_history_is_large(session, monkeypatch):
    monkeypatch.setattr(config, "AGENT_COMPACT_TOKENS", 10)
    session.messages = [{"role": "user", "content": "x" * 400},
                        {"role": "assistant", "content": [{"type": "text", "text": "y" * 400}]}]
    client = make_client([_msg([_text("ok")])])
    runner.run_turn(session, "más", "es", "/usr/bin/tshark", lambda e: None, client=client)
    assert client.calls[0]["context_management"] == {"edits": [{"type": "compact_20260112"}]}


def test_run_turn_maps_api_errors_to_user_messages(session):
    import anthropic
    import httpx

    from app.llm.service import AIServiceError, AIUnavailableError

    def failing_client(exc):
        c = FakeClient([])

        def stream(**kwargs):
            raise exc

        c.beta = SimpleNamespace(messages=SimpleNamespace(stream=stream))
        return c

    response = httpx.Response(401, request=httpx.Request("POST", "https://api.anthropic.com/v1/messages"))
    with pytest.raises(AIUnavailableError) as exc:
        runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None,
                        client=failing_client(anthropic.AuthenticationError("bad key", response=response, body=None)))
    assert "ANTHROPIC_API_KEY" in str(exc.value)
    response429 = httpx.Response(429, request=response.request)
    with pytest.raises(AIServiceError) as exc:
        runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None,
                        client=failing_client(anthropic.RateLimitError("slow down", response=response429, body=None)))
    assert exc.value.status_code == 429
    with pytest.raises(AIServiceError):
        runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None,
                        client=failing_client(anthropic.APIConnectionError(request=response.request)))
    assert session.messages == []


# ---- final-review fixes ------------------------------------------------------------
def test_limited_call_keeps_tools_and_disables_tool_choice(session, monkeypatch):
    """C1: the closing call must keep the tool set (API + cache prefix) and use tool_choice none."""
    monkeypatch.setattr(config, "AGENT_MAX_TOOL_CALLS", 1)
    client = make_client([
        _msg([_tool("a", "protocol_reference", {"topic": "tls"})], stop="tool_use"),
        _msg([_tool("b", "protocol_reference", {"topic": "tls"})], stop="tool_use"),
        _msg([_text("parte 1")], stop="max_tokens"),
        _msg([_text("parte 2")]),
    ])
    result = runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None, client=client)
    assert result.limited is True
    closing = client.calls[2]
    assert len(closing["tools"]) == len(client.calls[0]["tools"])
    assert closing["tool_choice"] == {"type": "none"}
    system_notes = [m for m in client.calls[3]["messages"] if m["role"] == "system"]
    assert len(system_notes) == 1  # appended once, not on every limited iteration


def test_history_carries_one_cache_breakpoint_at_the_end(session):
    """I1: the last user message of every call carries the cache breakpoint."""
    client = make_client([
        _msg([_tool("a", "protocol_reference", {"topic": "tls"})], stop="tool_use"),
        _msg([_text("ok")]),
    ])
    runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None, client=client)
    for call in client.calls:
        marked = [m for m in call["messages"] if isinstance(m["content"], list)
                  and m["content"] and m["content"][-1].get("cache_control")]
        assert len(marked) == 1 and marked[0] is call["messages"][-1]
    assert session.messages[-2]["content"][-1].get("cache_control") is None  # not persisted


def test_cancel_stops_turn_without_persisting(session):
    """C2: a cancelled turn (client gone) ends at the next event and leaves history untouched."""
    import threading

    cancel = threading.Event()
    client = make_client([
        _msg([_tool("a", "protocol_reference", {"topic": "tls"})], stop="tool_use"),
        _msg([_text("nunca")]),
    ])

    def emit(event):
        cancel.set()

    with pytest.raises(runner.TurnCancelled):
        runner.run_turn(session, "hola", "es", "/usr/bin/tshark", emit, client=client, cancel=cancel)
    assert session.messages == [] and session.usage.questions == 0


def test_session_gone_mid_turn_is_reported_distinctly(session, monkeypatch):
    """I5: a vanished capture closes the pending tool steps and raises SessionGoneError."""
    from contextlib import contextmanager

    @contextmanager
    def gone(_session):
        raise FileNotFoundError("pcap gone")
        yield  # pragma: no cover

    monkeypatch.setattr(runner.session_store, "decrypted_pcap", gone)
    client = make_client([_msg([_tool("a", "protocol_reference", {"topic": "tls"})], stop="tool_use")])
    events = []
    with pytest.raises(runner.SessionGoneError):
        runner.run_turn(session, "hola", "es", "/usr/bin/tshark", events.append, client=client)
    ends = [e for e in events if e.type == "tool_end"]
    assert len(ends) == 1 and ends[0].data["is_error"] is True
    assert session.messages == []


# ---- cache TTLs ---------------------------------------------------------------------
def test_cache_ttl_defaults_are_valid():
    assert config.parse_cache_ttls("1h", "5m") == ("1h", "5m")
    assert (config.CACHE_TTL_PREFIX, config.CACHE_TTL_MESSAGES) == ("1h", "5m") or \
        "CACHE_TTL_PREFIX" in __import__("os").environ  # a developer override is not a failure


def test_cache_ttl_5m_everywhere(session, monkeypatch):
    monkeypatch.setattr(config, "CACHE_TTL_PREFIX", "5m")
    monkeypatch.setattr(config, "CACHE_TTL_MESSAGES", "5m")
    client = make_client([_msg([_text("ok")])])
    runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None, client=client)
    call = client.calls[0]
    assert call["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert call["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    assert call["messages"][-1]["content"][-1]["cache_control"] == {"type": "ephemeral"}


def test_cache_ttl_1h_everywhere(session, monkeypatch):
    monkeypatch.setattr(config, "CACHE_TTL_MESSAGES", "1h")
    client = make_client([_msg([_text("ok")])])
    runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None, client=client)
    assert client.calls[0]["messages"][-1]["content"][-1]["cache_control"] == {"type": "ephemeral", "ttl": "1h"}


@pytest.mark.parametrize("prefix, messages", [("1h", "5m"), ("5m", "5m"), ("1h", "1h"), (" 1H ", "5M")])
def test_cache_ttl_accepted(prefix, messages):
    assert config.parse_cache_ttls(prefix, messages) in {("1h", "5m"), ("5m", "5m"), ("1h", "1h")}


@pytest.mark.parametrize("prefix, messages, fragment", [
    ("5m", "1h", "cannot be shorter"),     # 1h after 5m: the API answers 400
    ("2h", "5m", "CACHE_TTL_PREFIX"),
    ("1h", "300", "CACHE_TTL_MESSAGES"),
    ("", "5m", "CACHE_TTL_PREFIX"),
])
def test_cache_ttl_rejected(prefix, messages, fragment):
    with pytest.raises(ValueError, match=fragment):
        config.parse_cache_ttls(prefix, messages)


# ---- usage with the 5m/1h cache-write split -------------------------------------------
def _cached_usage(i, o, read, w5, w1, with_breakdown=True):
    usage = SimpleNamespace(input_tokens=i, output_tokens=o, cache_read_input_tokens=read,
                            cache_creation_input_tokens=w5 + w1)
    usage.cache_creation = (SimpleNamespace(ephemeral_5m_input_tokens=w5, ephemeral_1h_input_tokens=w1)
                            if with_breakdown else None)
    return usage


def test_usage_split_by_ttl_reaches_session_and_sse(session):
    first = _msg([_tool("a", "protocol_reference", {"topic": "tls"})], stop="tool_use")
    first.usage = _cached_usage(10, 5, 0, 300, 4000)
    second = _msg([_text("ok")])
    second.usage = _cached_usage(20, 7, 4300, 120, 0)
    events = []
    runner.run_turn(session, "hola", "es", "/usr/bin/tshark", events.append,
                    client=make_client([first, second]))
    usage = [e.data for e in events if e.type == "usage"][0]
    assert usage["cache_write_tokens"] == 4420
    assert usage["cache_write_5m_tokens"] == 420 and usage["cache_write_1h_tokens"] == 4000
    assert usage["cache_read_tokens"] == 4300
    assert session.usage.cache_write_5m_tokens == 420 and session.usage.cache_write_1h_tokens == 4000
    assert session.usage.cache_write_tokens == 4420


def test_usage_without_breakdown_counts_as_zero(session):
    msg = _msg([_text("ok")])
    msg.usage = _cached_usage(10, 5, 0, 0, 0)
    msg.usage.cache_creation_input_tokens = 900
    msg.usage.cache_creation = None
    events = []
    runner.run_turn(session, "hola", "es", "/usr/bin/tshark", events.append, client=make_client([msg]))
    usage = [e.data for e in events if e.type == "usage"][0]
    assert usage["cache_write_tokens"] == 900
    assert usage["cache_write_5m_tokens"] == 0 and usage["cache_write_1h_tokens"] == 0


# ---- optional usage log ---------------------------------------------------------------
SECRET_QUESTION = "¿por qué 10.66.77.88 habla con secreto.example?"


def _usage_lines(caplog):
    import json

    return [json.loads(r.getMessage().split(" ", 1)[1]) for r in caplog.records
            if r.name == "pcapanalyzer.agent" and r.getMessage().startswith("agent_usage ")]


def test_usage_log_is_off_by_default(session, caplog, monkeypatch):
    monkeypatch.setattr(config, "LOG_USAGE", False)
    caplog.set_level("INFO", logger="pcapanalyzer.agent")
    runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None,
                    client=make_client([_msg([_text("ok")])]))
    assert _usage_lines(caplog) == []


def test_usage_log_one_json_line_per_call_without_content(session, caplog, monkeypatch):
    monkeypatch.setattr(config, "LOG_USAGE", True)
    caplog.set_level("INFO", logger="pcapanalyzer.agent")
    first = _msg([_tool("a", "protocol_reference", {"topic": "tls"})], stop="tool_use")
    first.usage = _cached_usage(10, 5, 0, 300, 4000)
    runner.run_turn(session, SECRET_QUESTION, "es", "/usr/bin/tshark", lambda e: None,
                    client=make_client([first, _msg([_text("respuesta con 10.66.77.88")])]))
    runner.run_turn(session, "otra", "es", "/usr/bin/tshark", lambda e: None,
                    client=make_client([_msg([_text("ok")])]))
    lines = _usage_lines(caplog)
    assert [(line["question"], line["iteration"]) for line in lines] == [(1, 1), (1, 2), (2, 1)]
    assert lines[0]["seconds_since_previous_question"] is None
    assert lines[2]["seconds_since_previous_question"] >= 0
    assert lines[0]["session_id"] == session.id and lines[0]["model"] == "claude-opus-5-5"
    assert lines[0]["ephemeral_5m_input_tokens"] == 300 and lines[0]["ephemeral_1h_input_tokens"] == 4000
    assert lines[0]["cache_creation_input_tokens"] == 4300
    assert set(lines[0]) == {
        "session_id", "question", "iteration", "model", "seconds_since_previous_question",
        "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens",
        "ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens",
    }
    logged = caplog.text
    for forbidden in ("10.66.77.88", "secreto.example", "respuesta", "protocol_reference", "tls"):
        assert forbidden not in logged


# ---- thinking blocks go back to the API exactly as received ---------------------------
def test_thinking_blocks_are_replayed_unchanged(session):
    """Thinking blocks (signature included) are stored and re-sent byte for byte.

    Uses the real SDK response types, so _block_to_dict is exercised the same
    way as with the live API, including a field this SDK version does not know.
    """
    import copy as _copy
    import json

    from anthropic.types.beta import BetaMessage

    thinking = {"type": "thinking", "thinking": "",
                "signature": "EuYBCkQYAiJA+/sig==", "future_field": {"kept": True}}
    redacted = {"type": "redacted_thinking", "data": "EmwKAhgBEgy3opaque"}
    tool_use = {"type": "tool_use", "id": "toolu_1", "name": "protocol_reference", "input": {"topic": "tls"}}
    usage = {"input_tokens": 10, "output_tokens": 5}

    def api_message(content, stop):
        return BetaMessage.model_validate({
            "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
            "content": _copy.deepcopy(content), "stop_reason": stop, "stop_sequence": None, "usage": usage,
        })

    first_content = [thinking, redacted, tool_use]
    final_thinking = {"type": "thinking", "thinking": "", "signature": "Ep4CsecondSig=="}
    client = make_client([
        api_message(first_content, "tool_use"),
        api_message([final_thinking, {"type": "text", "text": "fin"}], "end_turn"),
        api_message([{"type": "text", "text": "ok"}], "end_turn"),
    ])
    runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None, client=client)

    # Stored exactly as received, in the same order (thinking first).
    assert session.messages[1] == {"role": "assistant", "content": first_content}
    assert session.messages[3]["content"][0] == final_thinking
    # Re-sent unchanged within the turn (the cache breakpoint never touches assistant turns).
    assert client.calls[1]["messages"][1] == {"role": "assistant", "content": first_content}

    # Next question: the whole earlier history is a byte-identical prefix.
    runner.run_turn(session, "otra", "es", "/usr/bin/tshark", lambda e: None, client=client)
    sent = client.calls[2]["messages"]
    for index in (1, 3):
        assert json.dumps(sent[index], sort_keys=True) == json.dumps(session.messages[index], sort_keys=True)
    assert sent[1]["content"][0]["signature"] == "EuYBCkQYAiJA+/sig=="
    assert sent[3]["content"][0] == final_thinking


def test_run_turn_charges_each_call_and_stops_tools_when_the_euro_cap_runs_out(session, monkeypatch):
    from app import guards

    monkeypatch.setattr(guards, "llm_budget", guards.DailyBudget())
    monkeypatch.setattr(runner, "llm_budget", guards.llm_budget)
    monkeypatch.setattr(config, "EUR_PER_USD", 1.0)
    # _usage(): 100 in + 50 out on Opus 5.5 = 0.0014 USD per call.
    monkeypatch.setattr(config, "LLM_MAX_EUR_PER_DAY", 0.002)
    client = make_client([
        _msg([_tool("a", "protocol_reference", {"topic": "tls"})], stop="tool_use"),
        _msg([_tool("b", "protocol_reference", {"topic": "tls"})], stop="tool_use"),  # over the cap
        _msg([_text("cierre")]),
    ])
    result = runner.run_turn(session, "hola", "es", "/usr/bin/tshark", lambda e: None, client=client)
    assert result.limited is True and result.text == "cierre"
    assert len(client.calls) == 3 and client.calls[-1]["tool_choice"] == {"type": "none"}
    assert guards.llm_budget.spent_eur(session.principal_id) == pytest.approx(3 * 0.0014)
