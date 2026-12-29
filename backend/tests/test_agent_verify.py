"""What the AI cites is run on the capture, and the confidence comes from that."""
from __future__ import annotations

import pytest

from app import config
from app.agent import runner, verify
from app.agent.prompts import INVESTIGATE_SENTINEL, NO_FAULT
from app.report import _inline_markup
from app.sessions import SessionStore
from app.tshark import find_tshark
from tests.test_agent_runner import _msg, _text, make_client
from tests.test_llm import make_analysis

TSHARK = find_tshark()


@pytest.fixture
def session(tmp_path, sample_pcap):
    return SessionStore(directory=str(tmp_path / "s")).create(
        "tok", str(sample_pcap), "sample.pcap", make_analysis(0))


def check(session, sample_pcap, text, **kwargs):
    return verify.verify_answer(session, str(sample_pcap), TSHARK, text, kwargs.pop("lang", "es"), **kwargs)


def status(outcome):
    return {(m["kind"], m["value"]): (m["status"], m["frames"]) for m in outcome["marks"]}


REPORT = """Miro la captura.

## Veredicto
Falla el servidor.

## Hallazgos
- **Uno** [[pkt: 1]]
  - detalle sin prueba
- **Dos** [[filter: tcp.flags.syn == 1]]

## Causa raíz probable
- Esto no es un hallazgo
"""


def test_marks_are_run_on_the_capture(session, sample_pcap):
    got = status(check(session, sample_pcap, (
        "a [[pkt: 1]] b [[pkt: 5-2]] c [[pkt: 99999]] d [[pkt: 0]] e [[filter: tcp]] "
        "f [[filter: tcp.port in {1, 2}]] g [[none: tcp.port in {1, 2}]] h [[none: tcp]] "
        "i [[filter: tcp.nonsense == 1]] j [[filter: tcp]]")))
    frames = got[("filter", "tcp")][1]
    assert frames > 1
    assert got == {
        ("pkt", "1-1"): ("ok", None), ("pkt", "2-5"): ("ok", None),
        ("pkt", "99999-99999"): ("failed", None), ("pkt", "0-0"): ("failed", None),
        ("filter", "tcp"): ("ok", frames),
        ("filter", "tcp.port in {1, 2}"): ("failed", 0),
        ("none", "tcp.port in {1, 2}"): ("ok", 0),
        ("none", "tcp"): ("failed", frames),
        ("filter", "tcp.nonsense == 1"): ("failed", None),
    }


def test_filters_on_content_are_not_run_without_permission(session, sample_pcap):
    text = '[[pkt: 1]] [[filter: frame contains "a"]]'
    outcome = check(session, sample_pcap, text)
    assert status(outcome)[("filter", 'frame contains "a"')] == ("unchecked", None)
    assert outcome["confidence"] == "medium"
    session.content_allowed = True
    assert status(check(session, sample_pcap, text))[("filter", 'frame contains "a"')][0] != "unchecked"


def test_marks_over_the_cap_are_left_unchecked(session, sample_pcap, monkeypatch):
    monkeypatch.setattr(config, "AGENT_CHECK_MAX_MARKS", 1)
    assert [m["status"] for m in check(session, sample_pcap, "[[pkt: 1]] [[pkt: 2]]")["marks"]] == ["ok", "unchecked"]


def test_findings_need_evidence(session, sample_pcap):
    good = check(session, sample_pcap, REPORT, report=True)
    assert (good["findings"], good["unbacked"], good["confidence"], good["reasons"]) == (2, 0, "high", [])
    bad = check(session, sample_pcap, REPORT.replace("[[pkt: 1]]", ""), report=True)
    assert bad["unbacked"] == 1 and bad["confidence"] == "medium"
    assert bad["reasons"] == [{"code": "unbacked", "n": 1}]
    # A report whose findings cannot be told apart is never "high".
    odd = check(session, sample_pcap, "## Otra cosa\n[[pkt: 1]]", report=True)
    assert odd["confidence"] == "medium" and odd["reasons"] == [{"code": "unread", "n": 0}]
    # With ### blocks, the bullets inside one are the same finding.
    blocks = REPORT.replace("- **Uno**", "### Uno\n- a\n- b").replace("- **Dos**", "### Dos\n")
    assert check(session, sample_pcap, blocks, report=True)["findings"] == 2


def test_confidence_falls_with_the_capture_and_the_failures(session, sample_pcap):
    assert check(session, sample_pcap, "[[pkt: 99999]]")["confidence"] == "low"
    assert check(session, sample_pcap, "sin pruebas", report=True)["confidence"] == "low"
    assert check(session, sample_pcap, "[[pkt: 1]]", limited=True)["confidence"] == "medium"
    session.analysis.capture_quality.verdict = "poor"
    assert check(session, sample_pcap, "[[pkt: 1]]")["confidence"] == "low"


def test_a_follow_up_without_marks_has_nothing_to_check(session, sample_pcap):
    assert check(session, sample_pcap, "Una alerta TLS 40 es handshake_failure.") is None


@pytest.mark.parametrize("lang, header", [("es", "Veredicto"), ("en", "Verdict")])
def test_no_fault_is_recognised_and_contrasted_with_the_detectors(session, sample_pcap, lang, header):
    text = "## %s\n%s [[pkt: 1]]\n" % (header, NO_FAULT[lang])
    clean = check(session, sample_pcap, text, lang=lang, report=True)
    assert clean["no_fault"] and clean["confidence"] == "high"
    session.analysis.issues = make_analysis(2).issues  # two critical ones
    contrary = check(session, sample_pcap, text, lang=lang, report=True)
    assert contrary["confidence"] == "low"
    assert contrary["reasons"] == [{"code": "against_detectors", "n": 2}]


def test_the_turn_reports_the_outcome_before_it_ends(session, sample_pcap, tmp_path, monkeypatch):
    store = SessionStore(directory=str(tmp_path / "t"))
    live = store.create("tok", str(sample_pcap), "sample.pcap", make_analysis(0))
    monkeypatch.setattr(runner, "session_store", store)
    events = []
    runner.run_turn(live, INVESTIGATE_SENTINEL, "es", TSHARK, events.append,
                    client=make_client([_msg([_text(REPORT)])]))
    assert [e.type for e in events][-3:] == ["checking", "checked", "done"]
    assert events[-2].data["confidence"] == "high"
    # The outcome is for the reader: the model never gets the counts.
    assert "confidence" not in str(live.messages[-1])

    monkeypatch.setattr(runner, "verify_answer", lambda *a: 1 / 0)
    events.clear()
    runner.run_turn(live, "otra", "es", TSHARK, events.append, client=make_client([_msg([_text("[[pkt: 1]]")])]))
    assert [e.type for e in events][-2:] == ["checking", "done"]


def test_absence_marks_read_well_in_the_pdf():
    assert _inline_markup("nadie [[none: arp]]", "es") == 'nadie sin paquetes para <font face="Courier">arp</font>'
