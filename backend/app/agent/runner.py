"""The tool-use loop: one user question -> model calls -> tools -> final answer.

The loop is written by hand (not the SDK tool runner) because it has to emit
progress events between calls and enforce the product's own caps. History is
append-only and only persisted to the session once the whole turn succeeded.
"""
from __future__ import annotations

import copy
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from .. import config, pricing
from ..guards import llm_budget
from ..llm.client import availability, get_client
from ..llm.service import AIServiceError, AIUnavailableError, map_api_error
from ..sessions import Session, session_store  # noqa: F401  (module attribute; tests swap it)
from .prompts import INVESTIGATE_SENTINEL, agent_system, investigate_request, limit_reached_note
from .tools import TOOL_DEFINITIONS, ToolContext, ToolResult, execute_tool, tool_result_block
from ..i18n import tr
from .verify import verify_answer

_FALLBACK_BETA = "server-side-fallback-2026-07-01"
_TASK_BUDGET_BETA = "task-budgets-2026-03-13"
_COMPACT_BETA = "compact-2026-01-12"
_MAX_TOKENS = 16000

logger = logging.getLogger("pcapanalyzer.agent")


def _cache_control(ttl: str) -> Dict[str, str]:
    """cache_control for a breakpoint; the 5m default is sent without ttl, as before."""
    if ttl == "1h":
        return {"type": "ephemeral", "ttl": "1h"}
    return {"type": "ephemeral"}


@dataclass
class TurnEvent:
    type: str  # tool_start | tool_end | text | usage | checking | checked | done | error
    data: dict


@dataclass
class TurnResult:
    text: str
    stop_reason: str
    limited: bool
    usage: Dict[str, int]


class AgentLimitError(RuntimeError):
    """The session already spent its token allowance."""


class TurnCancelled(RuntimeError):
    """The client went away; the turn stops at the next event and is not persisted."""


class SessionGoneError(RuntimeError):
    """The capture vanished (expired or deleted) while the turn was running."""


def _block_to_dict(block: Any) -> Dict[str, Any]:
    if hasattr(block, "model_dump"):
        return block.model_dump(exclude_none=True)
    return {k: v for k, v in vars(block).items() if v is not None}


def _label(name: str, tool_input: Dict[str, Any]) -> str:
    for key in ("display_filter", "kind", "stream_id", "topic"):
        if tool_input.get(key) not in (None, ""):
            return "%s: %s" % (name, tool_input[key])
    return name


def _estimate_tokens(messages: List[dict]) -> int:
    return len(json.dumps(messages, ensure_ascii=False, default=str)) // 4


def _call_usage(usage: Any) -> Dict[str, int]:
    """Token counts of one model call, with cache writes split by TTL.

    cache_write_tokens is the API total; the 5m/1h split comes from
    usage.cache_creation and may be missing (older responses), in which case
    both parts stay 0 and the frontend prices the total at the 5-minute rate.
    """
    return pricing.usage_from_response(usage)


def _empty_totals() -> Dict[str, int]:
    return {
        "input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "cache_write_tokens": 0,
        "cache_write_5m_tokens": 0, "cache_write_1h_tokens": 0,
    }


def _log_model_call(
    session_id: str, question: int, iteration: int, model: str,
    since_previous: Optional[float], usage: Dict[str, int],
) -> None:
    """One JSON line per model call when LOG_USAGE is on.

    Counters and identifiers only: never message text, questions, tool results
    or anything taken from the capture (it may hold third-party network data).
    """
    if not config.LOG_USAGE:
        return
    logger.info("agent_usage %s", json.dumps({
        "session_id": session_id,
        "question": question,
        "iteration": iteration,
        "model": model,
        "seconds_since_previous_question": None if since_previous is None else round(since_previous, 1),
        "input_tokens": usage["input_tokens"],
        "output_tokens": usage["output_tokens"],
        "cache_read_input_tokens": usage["cache_read_tokens"],
        "cache_creation_input_tokens": usage["cache_write_tokens"],
        "ephemeral_5m_input_tokens": usage["cache_write_5m_tokens"],
        "ephemeral_1h_input_tokens": usage["cache_write_1h_tokens"],
    }, sort_keys=True))


def _run_tools(
    session: Session,
    tshark_path: str,
    tool_uses: List[Any],
    emit: Callable[[TurnEvent], None],
) -> List[dict]:
    """Execute a batch of tool_use blocks under one decrypted copy of the capture."""
    results: List[dict] = []
    for block in tool_uses:
        emit(TurnEvent("tool_start", {"name": block.name, "label": _label(block.name, dict(block.input))}))
    try:
        pcap_cm = session_store.decrypted_pcap(session)
        pcap_path = pcap_cm.__enter__()
    except (OSError, ValueError) as exc:
        for block in tool_uses:
            emit(TurnEvent("tool_end", {"name": block.name, "ms": 0, "is_error": True, "truncated": False}))
        raise SessionGoneError(tr("La captura ya no está disponible.", "The capture is no longer available.")) from exc
    try:
        ctx = ToolContext(session=session, pcap_path=pcap_path, tshark_path=tshark_path)

        def one(block: Any):
            started = time.monotonic()
            result = execute_tool(ctx, block.name, dict(block.input))
            return block, result, int((time.monotonic() - started) * 1000)

        workers = max(1, min(config.AGENT_PARALLEL_TOOLS, len(tool_uses)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for block, result, ms in pool.map(one, tool_uses):
                emit(TurnEvent("tool_end", {
                    "name": block.name, "ms": ms, "is_error": result.is_error, "truncated": result.truncated,
                }))
                results.append(tool_result_block(block.id, result))
    finally:
        pcap_cm.__exit__(None, None, None)
    return results


def emit_check(session: Session, tshark_path: str, text: str, lang: str, limited: bool,
               report: bool, emit: Callable[[TurnEvent], None]) -> None:
    """Run what the answer cites and send the outcome. Never breaks the answer."""
    emit(TurnEvent("checking", {}))
    try:
        with session_store.decrypted_pcap(session) as pcap_path:
            outcome = verify_answer(session, pcap_path, tshark_path, text, lang, limited, report)
    except Exception as exc:  # the capture was deleted meanwhile, tshark failed...
        logger.warning("The evidence of an answer could not be checked (%s).", type(exc).__name__)
        return
    if outcome is not None:
        emit(TurnEvent("checked", outcome))


def _with_cache_breakpoint(history: List[dict]) -> List[dict]:
    """Copy of the history whose last *user* message ends with a cache breakpoint.

    The persisted history never carries cache_control; it is added per call so
    the growing prefix (system, tools, every earlier turn) is served from cache.
    """
    messages = list(history)
    for index in range(len(messages) - 1, -1, -1):
        if messages[index].get("role") != "user":
            continue
        message = dict(messages[index])
        content = message["content"]
        if isinstance(content, str):
            content = [{"type": "text", "text": content}]
        else:
            content = list(content)
        if content:
            content[-1] = dict(content[-1])
            content[-1]["cache_control"] = _cache_control(config.CACHE_TTL_MESSAGES)
        message["content"] = content
        messages[index] = message
        break
    return messages


def _budget_exhausted_results(tool_uses: List[Any]) -> List[dict]:
    result = ToolResult(content={"error": "tool_budget_exhausted"}, is_error=True)
    return [tool_result_block(block.id, result) for block in tool_uses]


def _charge_partial(session: Session, stream: Any) -> None:
    """Charge a call the user stopped halfway: Anthropic bills it all the same.

    The input tokens are known from the first event; the output is what the
    stream had reported so far, so this can fall a little short.
    """
    try:
        partial = stream.current_message_snapshot
        usage = _call_usage(partial.usage)
        model = getattr(partial, "model", None)
    except Exception:  # nothing received yet: nothing to charge
        return
    llm_budget.charge(session.principal_id, usage,
                      model if isinstance(model, str) and model else config.LLM_MODEL)


def run_turn(
    session: Session,
    user_text: str,
    lang: str,
    tshark_path: str,
    emit: Callable[[TurnEvent], None],
    client: Any = None,
    cancel: Optional[threading.Event] = None,
) -> TurnResult:
    raw_emit = emit

    def emit(event: TurnEvent) -> None:  # cooperative cancellation at every event
        if cancel is not None and cancel.is_set():
            raise TurnCancelled()
        raw_emit(event)

    spent = session.usage.input_tokens + session.usage.output_tokens
    if spent >= config.SESSION_MAX_TOKENS:
        raise AgentLimitError(tr("Esta sesión alcanzó su límite de tokens (%d).", "This session reached its token limit (%d).") % config.SESSION_MAX_TOKENS)
    if client is None:
        client = get_client()
        if client is None:
            raise AIUnavailableError(availability()["hint"])

    # For the usage log: start-to-start gap between questions, which is what
    # decides whether a 5-minute cache entry is still alive.
    question_number = session.usage.questions + 1
    question_started = time.time()
    since_previous = (
        question_started - session.last_question_at if session.last_question_at is not None else None
    )

    text = investigate_request(lang) if user_text == INVESTIGATE_SENTINEL else user_text
    history: List[dict] = list(session.messages) + [{"role": "user", "content": text}]
    system = [{"type": "text", "text": agent_system(lang), "cache_control": _cache_control(config.CACHE_TTL_PREFIX)}]
    tools = copy.deepcopy(TOOL_DEFINITIONS)
    tools[-1]["cache_control"] = _cache_control(config.CACHE_TTL_PREFIX)

    totals = _empty_totals()
    tool_calls = 0
    model_calls = 0
    limited = False
    note_added = False
    continued = False
    final_text = ""
    shown: List[str] = []  # everything the reader sees, comments between tool calls included
    stop_reason = "end_turn"

    while True:
        if cancel is not None and cancel.is_set():
            raise TurnCancelled()
        # The daily euro cap ran out during this question: answer with what
        # is known instead of spending more on tools (the first call of an
        # admitted question always runs).
        if not limited and model_calls and llm_budget.exhausted(session.principal_id):
            limited = True
        if limited and not note_added:
            history.append({"role": "system", "content": limit_reached_note(lang)})
            note_added = True
        # The tool set never changes mid-conversation (API requirement when the
        # history holds tool blocks, and the cached prefix starts with it);
        # the closing call just forbids further calls.
        kwargs: Dict[str, Any] = {
            "model": config.LLM_MODEL,
            "max_tokens": _MAX_TOKENS,
            "system": system,
            "tools": tools,
            "messages": _with_cache_breakpoint(history),
            "thinking": {"type": "adaptive"},
            "output_config": {
                "effort": config.AGENT_EFFORT,
                "task_budget": {"type": "tokens", "total": config.AGENT_TASK_BUDGET_TOKENS},
            },
            "betas": [_FALLBACK_BETA, _TASK_BUDGET_BETA],
            "fallbacks": "default",
        }
        if limited:
            kwargs["tool_choice"] = {"type": "none"}
        if _estimate_tokens(history) > config.AGENT_COMPACT_TOKENS:
            kwargs["context_management"] = {"edits": [{"type": "compact_20260112"}]}
            kwargs["betas"] = kwargs["betas"] + [_COMPACT_BETA]

        pieces: List[str] = []
        try:
            with client.beta.messages.stream(**kwargs) as stream:
                try:
                    for delta in stream.text_stream:
                        pieces.append(delta)
                        shown.append(delta)
                        emit(TurnEvent("text", {"delta": delta}))
                    final = stream.get_final_message()
                except TurnCancelled:
                    _charge_partial(session, stream)
                    raise
        except Exception as exc:  # translate SDK errors into messages the user can act on
            raise map_api_error(exc) from exc
        model_calls += 1
        call_usage = _call_usage(final.usage)
        answered_by = getattr(final, "model", None)
        llm_budget.charge(session.principal_id, call_usage,
                          answered_by if isinstance(answered_by, str) and answered_by else config.LLM_MODEL)
        for key, value in call_usage.items():
            totals[key] += value
        _log_model_call(
            session.id, question_number, model_calls, str(getattr(final, "model", "") or ""),
            since_previous, call_usage,
        )
        history.append({"role": "assistant", "content": [_block_to_dict(b) for b in final.content]})
        stop_reason = final.stop_reason

        if stop_reason == "refusal":
            raise AIServiceError(tr("El modelo no procesó esta pregunta.", "The model did not process this question."))

        tool_uses = [b for b in final.content if getattr(b, "type", None) == "tool_use"]
        if stop_reason == "tool_use" and tool_uses:
            over_tools = tool_calls + len(tool_uses) > config.AGENT_MAX_TOOL_CALLS
            over_calls = model_calls >= config.AGENT_MAX_MODEL_CALLS - 1
            if limited or over_tools or over_calls:
                history.append({"role": "user", "content": _budget_exhausted_results(tool_uses)})
                limited = True
                continue
            history.append({"role": "user", "content": _run_tools(session, tshark_path, tool_uses, emit)})
            tool_calls += len(tool_uses)
            continue

        final_text = "".join(pieces) or "".join(
            getattr(b, "text", "") for b in final.content if getattr(b, "type", None) == "text"
        )
        if stop_reason == "max_tokens" and not continued:
            continued = True
            history.append({"role": "user", "content": "Continue exactly where you stopped."})
            continue
        break

    session.messages = history
    session.usage.input_tokens += totals["input_tokens"]
    session.usage.output_tokens += totals["output_tokens"]
    session.usage.cache_read_tokens += totals["cache_read_tokens"]
    session.usage.cache_write_tokens += totals["cache_write_tokens"]
    session.usage.cache_write_5m_tokens += totals["cache_write_5m_tokens"]
    session.usage.cache_write_1h_tokens += totals["cache_write_1h_tokens"]
    session.usage.questions += 1
    session.last_question_at = question_started
    usage_event = dict(totals)
    usage_event["session_total_tokens"] = session.usage.input_tokens + session.usage.output_tokens
    emit(TurnEvent("usage", usage_event))
    emit_check(session, tshark_path, "".join(shown), lang, limited, user_text == INVESTIGATE_SENTINEL, emit)
    emit(TurnEvent("done", {"stop_reason": stop_reason, "limited": limited}))
    return TurnResult(text=final_text, stop_reason=stop_reason, limited=limited, usage=usage_event)
