"""Calls to the Anthropic API for diagnosis and NL -> filter translation."""
from __future__ import annotations

import json
from contextvars import ContextVar
from typing import Any, Dict, Optional

from .. import config, pricing
from ..guards import llm_budget
from ..models import AnalysisResult
from . import local
from .context import build_llm_context
from .errors import AIServiceError, AIUnavailableError
from .prompts import (
    CONFIG_INTENT_SCHEMA,
    CONFIG_TEMPLATE_FIELDS,
    QUERY_OUTPUT_SCHEMA,
    config_intent_system,
    diagnosis_system,
    query_system,
)
from ..i18n import tr


# Principal whose daily euro budget pays for the calls made in this context
# (set by the HTTP endpoints; None, e.g. from the CLI, charges nobody).
charge_principal: ContextVar[Optional[str]] = ContextVar("charge_principal", default=None)


def map_api_error(exc: Exception) -> Exception:
    """An SDK error as something the user can act on; unknown errors pass through."""
    try:
        import anthropic
    except Exception:  # pragma: no cover
        return exc
    if isinstance(exc, anthropic.AuthenticationError):
        return AIUnavailableError(tr(
            "La API de Anthropic rechazó la clave (401). Revisa ANTHROPIC_API_KEY en el backend y reinícialo.",
            "The Anthropic API rejected the key (401). Check ANTHROPIC_API_KEY in the backend and restart it."))
    if isinstance(exc, anthropic.PermissionDeniedError):
        return AIServiceError(tr(
            "La clave de Anthropic no tiene permiso para este modelo (403).",
            "The Anthropic key has no permission for this model (403)."), status_code=403)
    if isinstance(exc, anthropic.RateLimitError):
        return AIServiceError(tr(
            "Límite de peticiones de la API de Anthropic alcanzado; inténtalo de nuevo en unos segundos.",
            "The Anthropic API rate limit was reached; try again in a few seconds."), status_code=429)
    if isinstance(exc, anthropic.APIStatusError):
        # An account without credit gets a 400 whose only clue is its text.
        if "credit balance" in str(exc).lower():
            return AIServiceError(tr(
                "La cuenta de Anthropic no tiene saldo: añade crédito en "
                "https://platform.claude.com/spending/billing y vuelve a intentarlo.",
                "The Anthropic account has no credit left: add some at "
                "https://platform.claude.com/spending/billing and try again."), status_code=402)
        return AIServiceError(tr("Error de la API de Anthropic (%s).", "Anthropic API error (%s).") % exc.status_code)
    if isinstance(exc, anthropic.APIConnectionError):
        return AIServiceError(tr(
            "No se pudo conectar con la API de Anthropic.", "Could not connect to the Anthropic API."))
    return exc


def _require_client():
    from .client import availability, get_client

    client = get_client()
    if client is None:
        raise AIUnavailableError(availability()["hint"])
    return client


def _call(client, *, system: str, user_content: str, output_schema=None):
    """One messages.create call with the shared error handling."""
    import anthropic

    kwargs: Dict[str, Any] = {
        "model": config.LLM_MODEL,
        "max_tokens": config.LLM_MAX_TOKENS,
        "system": system,
        "thinking": {"type": "adaptive"},
        "messages": [{"role": "user", "content": user_content}],
    }
    if output_schema is not None:
        kwargs["output_config"] = {
            "format": {"type": "json_schema", "schema": output_schema}
        }
    try:
        response = client.messages.create(**kwargs)
    except TypeError as exc:
        # SDK raises TypeError at request time when no credential resolved.
        if "authentication" in str(exc).lower():
            from .client import availability

            raise AIUnavailableError(availability()["hint"])
        raise
    except anthropic.APIError as exc:
        raise map_api_error(exc) from exc

    principal = charge_principal.get()
    if principal is not None:
        usage = getattr(response, "usage", None)
        if usage is not None:
            llm_budget.charge(principal, pricing.usage_from_response(usage),
                              getattr(response, "model", None) or config.LLM_MODEL)

    if response.stop_reason == "refusal":
        raise AIServiceError(tr("El modelo declinó procesar esta petición.", "The model declined to process this request."))
    if response.stop_reason == "max_tokens":
        raise AIServiceError(tr("La respuesta del modelo se truncó; inténtalo de nuevo.", "The model response was cut off; try again."))

    text = next((b.text for b in response.content if b.type == "text"), None)
    if not text:
        raise AIServiceError(tr("El modelo no devolvió texto.", "The model returned no text."))
    return text, response


def diagnose(analysis: AnalysisResult, lang: str = "es") -> Dict[str, Any]:
    if config.LLM_DEMO:
        from .demo import demo_diagnosis

        return demo_diagnosis(analysis, lang)
    # The local mode never touches the Anthropic client nor the euro budget.
    client = None if local.enabled() else _require_client()
    context = build_llm_context(analysis)
    user_content = (
        "Analyze this capture summary and produce the diagnosis:\n\n"
        + json.dumps(context, ensure_ascii=False)
    )
    if client is None:
        answer = local.chat(diagnosis_system(lang), user_content)
        return {"diagnosis": answer["text"], "model": answer["model"], "usage": answer["usage"]}
    text, response = _call(client, system=diagnosis_system(lang), user_content=user_content)
    return {
        "diagnosis": text.strip(),
        "model": response.model,
        "usage": {
            "input_tokens": response.usage.input_tokens,
            "output_tokens": response.usage.output_tokens,
        },
    }


def translate_query(question: str, analysis: AnalysisResult, lang: str = "es") -> Dict[str, Any]:
    if config.LLM_DEMO:
        from .demo import demo_query

        return demo_query(question, analysis, lang)
    client = _require_client()
    context = build_llm_context(analysis)
    user_content = (
        "Question: %s\n\nCapture summary JSON:\n%s"
        % (question, json.dumps(context, ensure_ascii=False))
    )
    text, response = _call(
        client,
        system=query_system(lang),
        user_content=user_content,
        output_schema=QUERY_OUTPUT_SCHEMA,
    )
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        raise AIServiceError(tr("El modelo devolvió una respuesta no parseable.", "The model returned a response that could not be parsed."))

    valid_streams = {c.stream_id for c in analysis.conversations.tcp}
    valid_issues = {i.id for i in analysis.issues}
    matched_issue_ids = [
        i for i in data["matched_issue_ids"] if i in valid_issues
    ]
    issue_streams = {
        int(issue.evidence[key])
        for issue in analysis.issues
        if issue.id in matched_issue_ids
        for key in ("stream_id", "tcp_stream")
        if isinstance(issue.evidence.get(key), int)
    }
    return {
        "filter": data["filter"],
        "explanation": data["explanation"],
        "matched_tcp_streams": sorted(
            set(s for s in data["matched_tcp_streams"] if s in valid_streams)
            | (issue_streams & valid_streams)
        ),
        "matched_issue_ids": matched_issue_ids,
        "model": response.model,
    }


def config_intent(text: str, vendor: str, names: Dict[str, Any]) -> Dict[str, Any]:
    """Free text to the config generator's form fields (never commands)."""
    if config.LLM_DEMO:
        raise AIUnavailableError(tr("Sin IA en el modo demo: se usa la lectura local.",
                                    "No AI in demo mode: the local reader is used."))
    client = _require_client()
    user_content = "Request:\n%s\n\nDevice names (from the uploaded config, may be empty):\n%s" % (
        text, json.dumps(names, ensure_ascii=False))
    raw, response = _call(client, system=config_intent_system(vendor), user_content=user_content,
                          output_schema=CONFIG_INTENT_SCHEMA)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise AIServiceError(tr("El modelo devolvió una respuesta no parseable.",
                                "The model returned a response that could not be parsed."))
    template = data.get("template")
    allowed = set(CONFIG_TEMPLATE_FIELDS.get(template, ()))
    values = {}
    for item in data.get("values", []):
        key, value = item.get("field"), item.get("value")
        if key in allowed and isinstance(value, str) and len(value) <= 200:
            values[key] = value.strip()
    return {
        "template": template if allowed else None,
        "values": values,
        "model": response.model,
    }
