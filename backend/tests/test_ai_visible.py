"""Allowlist of the analysis fields the AI may see (app/ai_visible.py)."""
from __future__ import annotations

import json
import typing

import pydantic
import pytest

from app.ai_visible import AI_HIDDEN, AI_VISIBLE, visible_dump
from app.llm.context import build_llm_context
from app.models import AnalysisResult, FileInfo
from tests.test_llm import make_analysis

# Sections of AnalysisResult that capture_overview and the diagnosis send.
SECTIONS = (
    "file", "summary", "capture_quality", "protocols", "conversations", "tunnels", "issues",
    "expert_info", "dns_queries", "tls_sessions", "http_requests", "dhcp_leases",
    "network_location", "response_split", "response_times", "ruled_out", "conversation_digests", "service_response_times", "resolved_names",
)


def _models(annotation, found):
    for arg in typing.get_args(annotation) or (annotation,):
        if isinstance(arg, type) and issubclass(arg, pydantic.BaseModel):
            if arg not in found:
                found.add(arg)
                for field in arg.model_fields.values():
                    _models(field.annotation, found)
        else:
            _models_in_args(arg, found)
    return found


def _models_in_args(annotation, found):
    for arg in typing.get_args(annotation):
        _models(arg, found)


def _reachable():
    found = set()
    for name in SECTIONS:
        _models(AnalysisResult.model_fields[name].annotation, found)
    return found


def test_every_field_the_ai_could_see_has_a_decision():
    # A new model field is hidden until someone adds it to AI_VISIBLE (or
    # records in AI_HIDDEN why it stays out): this test names it.
    undecided = []
    for model in _reachable():
        visible = AI_VISIBLE.get(model.__name__, frozenset())
        hidden = AI_HIDDEN.get(model.__name__, frozenset())
        assert not visible & hidden, model.__name__
        undecided += ["%s.%s" % (model.__name__, f) for f in model.model_fields
                      if f not in visible and f not in hidden]
    assert undecided == []


def test_lists_only_name_real_fields():
    models = {m.__name__: m for m in _reachable()}
    for table in (AI_VISIBLE, AI_HIDDEN):
        for name, listed in table.items():
            assert name in models, name
            assert listed <= set(models[name].model_fields), name


def test_unlisted_fields_and_models_are_dropped(monkeypatch):
    info = FileInfo(name="a.pcap", size_bytes=10)
    assert visible_dump(info) == {"name": "a.pcap", "size_bytes": 10}
    monkeypatch.setitem(AI_VISIBLE, "FileInfo", frozenset({"name"}))
    assert visible_dump([info]) == [{"name": "a.pcap"}]

    class NewThing(pydantic.BaseModel):
        secret: str = "x"

    assert visible_dump({"k": NewThing()}) == {"k": {}}


def test_diagnosis_summary_leaves_out_hidden_texts():
    analysis = make_analysis()
    from app.models import QualityNote

    analysis.capture_quality.notes.append(QualityNote(
        code="dup", severity="info", title="t", detail="d", title_en="NOTE-EN", detail_en="NOTE-EN"))
    text = json.dumps(build_llm_context(analysis))
    assert "NOTE-EN" not in text and '"code": "dup"' in text


@pytest.mark.parametrize("section", ["tunnels", "capture_quality"])
def test_diagnosis_summary_uses_the_allowlist(section):
    # Sections the summary used to send as whole models.
    context = build_llm_context(make_analysis())
    assert context[section] == visible_dump(getattr(make_analysis(), section))
