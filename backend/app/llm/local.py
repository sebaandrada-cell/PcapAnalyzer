"""Diagnosis with a model that runs on the user's own machine (Ollama).

Only the one-shot diagnosis is offered: small models follow the structured
summary well, but in the investigation they invent filters and take far too
long. With LLM_LOCAL_URL set nothing goes to Anthropic, even if a key exists
(see client.get_client), so a wrong setting can never send data out.
"""
from __future__ import annotations

import logging
import threading
from typing import Any, Dict

import httpx

from .. import config
from ..i18n import tr
from .errors import AIServiceError, AIUnavailableError

logger = logging.getLogger(__name__)

# A second model run on the same computer would only slow both down.
_running = threading.Lock()


def enabled() -> bool:
    return bool(config.LLM_LOCAL_URL)


def investigation_hint() -> str:
    return tr(
        "Con la IA local solo está disponible el diagnóstico; la investigación y las preguntas "
        "necesitan la API de Anthropic.",
        "With the local AI only the diagnosis is available; the investigation and the questions "
        "need the Anthropic API.")


def _client() -> httpx.Client:
    # trust_env=False: a corporate HTTP_PROXY must not see the capture summary.
    # Redirects stay off (httpx default) for the same reason.
    return httpx.Client(trust_env=False, timeout=httpx.Timeout(config.LLM_LOCAL_TIMEOUT_S, connect=10))


def _bad_status(response: httpx.Response) -> AIServiceError:
    try:
        reason = str(response.json().get("error", ""))
    except (ValueError, AttributeError):
        reason = ""
    if response.status_code == 404:
        return AIServiceError(tr(
            "Ollama no tiene el modelo %s. Descárgalo con: ollama pull %s",
            "Ollama does not have the model %s. Download it with: ollama pull %s",
        ) % (config.LLM_LOCAL_MODEL, config.LLM_LOCAL_MODEL))
    if response.status_code == 400 and "context" in reason:
        return AIServiceError(tr(
            "El resumen de la captura no cabe en el contexto del modelo local (%d tokens). "
            "Sube LLM_LOCAL_CONTEXT y reinicia el backend.",
            "The capture summary does not fit in the local model's context (%d tokens). "
            "Raise LLM_LOCAL_CONTEXT and restart the backend.") % config.LLM_LOCAL_CONTEXT)
    return AIServiceError(tr("Error de la IA local (%s).", "Local AI error (%s).") % response.status_code)


def chat(system: str, user_content: str) -> Dict[str, Any]:
    """One answer from the local model: text, model and token counters."""
    if not _running.acquire(blocking=False):
        raise AIServiceError(tr(
            "Ya hay un diagnóstico local en curso; espera a que termine.",
            "A local diagnosis is already running; wait for it to finish."), status_code=409)
    try:
        with _client() as client:
            response = client.post(config.LLM_LOCAL_URL + "/api/chat", json={
                "model": config.LLM_LOCAL_MODEL,
                "stream": False,
                # Reasoning models spend the whole output limit thinking and
                # return a cut-off answer.
                "think": False,
                # Fail when the summary does not fit instead of dropping part of it.
                "truncate": False,
                "options": {"num_ctx": config.LLM_LOCAL_CONTEXT, "num_predict": config.LLM_MAX_TOKENS},
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user_content},
                ],
            })
    except httpx.TimeoutException:
        raise AIServiceError(tr(
            "La IA local no terminó en %d s. Prueba un modelo más pequeño o sube LLM_LOCAL_TIMEOUT_S.",
            "The local AI did not finish within %d s. Try a smaller model or raise LLM_LOCAL_TIMEOUT_S.",
        ) % config.LLM_LOCAL_TIMEOUT_S, status_code=504)
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        logger.warning("Local AI request failed: %s", type(exc).__name__)
        raise AIUnavailableError(tr(
            "No se pudo conectar con Ollama. Comprueba que está abierto y que LLM_LOCAL_URL es correcta.",
            "Could not connect to Ollama. Check that it is running and that LLM_LOCAL_URL is right."))
    finally:
        _running.release()

    if response.status_code != 200:
        raise _bad_status(response)
    try:
        data = response.json()
        text = data["message"]["content"].strip()
        cut_off = data.get("done_reason") == "length"
        usage = {
            "input_tokens": int(data.get("prompt_eval_count") or 0),
            "output_tokens": int(data.get("eval_count") or 0),
        }
    except (ValueError, KeyError, TypeError, AttributeError):
        raise AIServiceError(tr(
            "La IA local devolvió una respuesta que no se entiende. ¿Es LLM_LOCAL_URL un servidor Ollama?",
            "The local AI returned a response that could not be read. Is LLM_LOCAL_URL an Ollama server?"))
    if cut_off:
        raise AIServiceError(tr("La respuesta del modelo se truncó; inténtalo de nuevo.",
                                "The model response was cut off; try again."))
    if not text:
        raise AIServiceError(tr("El modelo no devolvió texto.", "The model returned no text."))
    return {"text": text, "model": config.LLM_LOCAL_MODEL, "usage": usage}
