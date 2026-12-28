"""HTTP surface of investigation sessions and the agent chat (SSE)."""
from __future__ import annotations

import json
import logging
import queue
import threading
from contextlib import contextmanager
from dataclasses import asdict
from typing import Dict, Iterator, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from pydantic import BaseModel, Field
from starlette.responses import StreamingResponse

try:
    from typing import Literal
except ImportError:  # pragma: no cover
    from typing_extensions import Literal

from .. import config
from ..analysis.engine import query_packets
from ..analysis.stream_graph import build_stream_graph
from ..analysis.traffic_zoom import build_traffic_window
from ..auth import Principal, require_api_token, require_api_token_no_rate_limit
from ..guards import llm_budget
from ..llm.client import availability, get_client
from ..llm.service import AIServiceError, AIUnavailableError
from ..models import PacketRow, StreamGraph, TrafficWindow
from ..sessions import Session, session_store
from ..tshark import TsharkError, TsharkTimeoutError, find_tshark, install_instructions
from .demo import DEMO_CHAT_REPLY, demo_investigation
from .prompts import INVESTIGATE_SENTINEL
from .runner import AgentLimitError, SessionGoneError, TurnCancelled, TurnEvent, emit_check, run_turn
from .fields import redact_content_history
from .tshark_run import ToolError, ToolTimeout, validate_filter
from ..i18n import reset_lang, set_lang, tr

logger = logging.getLogger("pcapanalyzer.agent")
router = APIRouter()
_workers = threading.BoundedSemaphore(max(1, config.AGENT_WORKERS))
# Each packet query is one tshark run over the capture: bound how many run at once.
_packet_queries = threading.BoundedSemaphore(max(1, config.PACKET_QUERY_WORKERS))
# One search at a time per user, so a single token cannot hold every slot.
_tenants_querying: set = set()
_tenants_lock = threading.Lock()


def ai_available() -> bool:  # module attribute so tests can swap it
    return get_client() is not None


class SessionPatch(BaseModel):
    content_allowed: bool


class SessionStatus(BaseModel):
    id: str
    expires_at: float
    ttl_minutes: int
    content_allowed: bool
    usage: Dict[str, int]
    messages: int


def _not_found() -> HTTPException:
    # 404 for foreign sessions too: do not reveal that the id exists.
    return HTTPException(status_code=404, detail=tr("Sesión no encontrada o caducada.", "Session not found or expired."))


def _status(session: Session) -> SessionStatus:
    from .. import config

    return SessionStatus(
        id=session.id,
        expires_at=session.expires_at(),
        ttl_minutes=config.SESSION_TTL_MINUTES,
        content_allowed=session.content_allowed,
        usage=asdict(session.usage),
        messages=sum(1 for m in session.messages if m.get("role") == "user"),
    )


@router.get("/sessions/{session_id}", response_model=SessionStatus)
def session_status(
    session_id: str,
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> SessionStatus:
    session = session_store.peek(session_id, principal.tenant_id)  # status checks do not renew the TTL
    if session is None:
        raise _not_found()
    return _status(session)


@router.patch("/sessions/{session_id}", response_model=SessionStatus)
def session_patch(
    session_id: str,
    patch: SessionPatch,
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> SessionStatus:
    session = session_store.get(session_id, principal.tenant_id)
    if session is None:
        raise _not_found()
    if patch.content_allowed or not session.content_allowed:
        session.content_allowed = patch.content_allowed
        return _status(session)
    # Turning content off also removes the content the AI already read, so it is
    # not sent again with the next question. A running turn would write its own
    # copy of the history back at the end, so wait for it to finish.
    if not session.lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail=tr(
            "Espera a que termine la investigación en curso para desactivar el contenido.",
            "Wait for the running investigation to finish before turning content off."))
    try:
        session.content_allowed = False
        session.messages = redact_content_history(session.messages)
    finally:
        session.lock.release()
    return _status(session)


@router.delete("/sessions/{session_id}", status_code=204, response_class=Response)
def session_delete(
    session_id: str,
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> Response:
    if not session_store.delete(session_id, principal.tenant_id):
        raise _not_found()
    return Response(status_code=204)


# ---- packets ------------------------------------------------------------------------
class PacketQuery(BaseModel):
    filter: str = Field(default="", max_length=2000)
    limit: int = Field(default=500, ge=1, le=config.PACKET_QUERY_MAX_ROWS)
    offset: int = Field(default=0, ge=0, le=5_000_000)


class PacketQueryResult(BaseModel):
    filter: str
    rows: List[PacketRow]
    offset: int
    has_more: bool
    # Total matches when the whole result fitted in this page, else None.
    matched: Optional[int] = None


@contextmanager
def _query_slot(principal: Principal) -> Iterator[None]:
    """One tshark run over a session capture: bounded globally and per user."""
    busy = HTTPException(
        status_code=429,
        detail=tr("Hay otras búsquedas en curso. Inténtalo de nuevo en unos segundos.", "Other searches are running. Try again in a few seconds."),
        headers={"Retry-After": "3"},
    )
    with _tenants_lock:
        if principal.tenant_id in _tenants_querying:
            raise busy
        _tenants_querying.add(principal.tenant_id)
    if not _packet_queries.acquire(blocking=False):
        with _tenants_lock:
            _tenants_querying.discard(principal.tenant_id)
        raise busy
    try:
        yield
    finally:
        _packet_queries.release()
        with _tenants_lock:
            _tenants_querying.discard(principal.tenant_id)


@router.post("/sessions/{session_id}/packets", response_model=PacketQueryResult)
def session_packets(
    session_id: str,
    query: PacketQuery,
    principal: Principal = Depends(require_api_token),
) -> PacketQueryResult:
    """Apply a real Wireshark display filter to the capture kept for the session.

    The packet list in the analysis holds only the first packets; this reaches
    the whole capture. Headers and metadata only, same row shape as the list.
    """
    session = session_store.get(session_id, principal.tenant_id)
    if session is None:
        raise _not_found()
    display_filter = query.filter.strip()
    if any(ch in display_filter for ch in "\n\r\x00"):
        raise HTTPException(status_code=422, detail=tr("Filtro no válido: no se admiten saltos de línea.", "Invalid filter: line breaks are not allowed."))
    tshark = find_tshark()
    if tshark is None:
        raise HTTPException(status_code=503, detail=install_instructions())
    try:
        with _query_slot(principal), session_store.decrypted_pcap(session) as pcap_path:
            if display_filter:
                validate_filter(pcap_path, display_filter)
            rows, has_more, matched = query_packets(
                tshark, pcap_path, session.analysis, display_filter, query.limit, query.offset)
    except (ToolTimeout, TsharkTimeoutError):
        raise HTTPException(
            status_code=504,
            detail=tr("La búsqueda tardó demasiado. Acota el filtro (por ejemplo, a una conversación).", "The search took too long. Narrow the filter (for example, to one conversation)."),
        )
    except ToolError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except TsharkError:
        logger.warning("tshark falló en una consulta de paquetes.", exc_info=True)
        raise HTTPException(status_code=502, detail=tr("tshark no pudo leer la captura.", "tshark could not read the capture."))
    except OSError:
        raise _not_found()  # the session expired while the query was running
    return PacketQueryResult(
        filter=display_filter,
        rows=rows,
        offset=query.offset,
        has_more=has_more,
        matched=None if has_more else matched,
    )


@router.get("/sessions/{session_id}/streams/{stream}/graph", response_model=StreamGraph)
def session_stream_graph(
    session_id: str,
    stream: int = Path(..., ge=0, le=100_000_000),
    principal: Principal = Depends(require_api_token),
) -> StreamGraph:
    """Throughput, bytes in flight and window of one TCP conversation."""
    session = session_store.get(session_id, principal.tenant_id)
    if session is None:
        raise _not_found()
    tshark = find_tshark()
    if tshark is None:
        raise HTTPException(status_code=503, detail=install_instructions())
    try:
        with _query_slot(principal), session_store.decrypted_pcap(session) as pcap_path:
            graph = build_stream_graph(tshark, pcap_path, session.analysis, stream)
    except TsharkTimeoutError:
        raise HTTPException(
            status_code=504,
            detail=tr("La gráfica tardó demasiado en calcularse.", "The graph took too long to compute."),
        )
    except TsharkError:
        logger.warning("tshark falló al calcular una gráfica TCP.", exc_info=True)
        raise HTTPException(status_code=502, detail=tr("tshark no pudo leer la captura.", "tshark could not read the capture."))
    except OSError:
        raise _not_found()
    if graph is None:
        raise HTTPException(status_code=404, detail=tr("Esa conversación TCP no está en la captura.", "That TCP conversation is not in the capture."))
    return graph


@router.get("/sessions/{session_id}/traffic", response_model=TrafficWindow)
def session_traffic(
    session_id: str,
    start: float = Query(..., ge=0, le=1e10, allow_inf_nan=False),
    end: float = Query(..., gt=0, le=1e10, allow_inf_nan=False),
    principal: Principal = Depends(require_api_token),
) -> TrafficWindow:
    """The traffic chart between two moments of the capture, in finer buckets."""
    if end - start < config.TRAFFIC_ZOOM_MIN_S:
        raise HTTPException(status_code=422, detail=tr(
            "La ventana de tiempo es demasiado estrecha.", "The time window is too narrow."))
    session = session_store.get(session_id, principal.tenant_id)
    if session is None:
        raise _not_found()
    tshark = find_tshark()
    if tshark is None:
        raise HTTPException(status_code=503, detail=install_instructions())
    try:
        with _query_slot(principal), session_store.decrypted_pcap(session) as pcap_path:
            return build_traffic_window(tshark, pcap_path, session.analysis, start, end)
    except TsharkTimeoutError:
        raise HTTPException(
            status_code=504,
            detail=tr("La gráfica tardó demasiado en calcularse.", "The graph took too long to compute."),
        )
    except TsharkError:
        logger.warning("tshark falló al ampliar la gráfica de tráfico.", exc_info=True)
        raise HTTPException(status_code=502, detail=tr("tshark no pudo leer la captura.", "tshark could not read the capture."))
    except OSError:
        raise _not_found()


# ---- chat --------------------------------------------------------------------------
class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    lang: Literal["es", "en"] = "es"


_SSE_HEADERS = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}


def _sse(event: str, data: dict) -> str:
    return "event: %s\ndata: %s\n\n" % (event, json.dumps(data, ensure_ascii=False))


def _generic_error() -> str:
    return tr("La investigación falló; inténtalo de nuevo.",
              "The investigation failed; try again.")


def _session_gone() -> str:
    return tr("La captura ya no está disponible; vuelve a analizarla.",
              "The capture is no longer available; analyse it again.")


def _demo_stream(session: Session, request: ChatRequest) -> Iterator[str]:
    try:
        if request.message == INVESTIGATE_SENTINEL:
            text = demo_investigation(session.analysis, request.lang)
            session.messages.append({"role": "user", "content": request.message})
            session.messages.append({"role": "assistant", "content": [{"type": "text", "text": text}]})
        else:
            text = DEMO_CHAT_REPLY.get(request.lang, DEMO_CHAT_REPLY["es"])
        for paragraph in text.split("\n\n"):
            yield _sse("text", {"delta": paragraph + "\n\n"})
        tshark_path = find_tshark()
        if request.message == INVESTIGATE_SENTINEL and tshark_path is not None:
            events: List[TurnEvent] = []
            emit_check(session, tshark_path, text, request.lang, False, True, events.append)
            for event in events:
                yield _sse(event.type, event.data)
        yield _sse("done", {"stop_reason": "end_turn", "limited": False, "demo": True})
    finally:
        session.lock.release()


class _TurnStream:
    """Iterable of SSE frames for one turn.

    The worker thread owns the session lock and the worker slot and releases
    them itself when the turn ends. Closing (or dropping) this stream only sets
    the cancel flag: the turn stops at its next event and is not persisted.
    """

    def __init__(self) -> None:
        self.events: "queue.Queue[object]" = queue.Queue()
        self.finished = object()
        self.cancel = threading.Event()

    def __iter__(self) -> Iterator[str]:
        try:
            while True:
                item = self.events.get()
                if item is self.finished:
                    break
                assert isinstance(item, TurnEvent)
                yield _sse(item.type, item.data)
        finally:
            self.cancel.set()

    def close(self) -> None:
        self.cancel.set()

    def __del__(self) -> None:  # the client went away without consuming the stream
        self.cancel.set()


def _start_turn(session: Session, request: ChatRequest, tshark_path: str) -> _TurnStream:
    """Acquire the session lock and a worker slot, hand them to the worker thread."""
    if not session.lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail=tr("Hay una investigación en curso en esta sesión.", "An investigation is already running in this session."))
    if not _workers.acquire(blocking=False):
        session.lock.release()
        raise HTTPException(status_code=429, detail=tr("Hay demasiadas investigaciones en curso; inténtalo en un momento.", "Too many investigations are running; try again in a moment."))
    stream = _TurnStream()
    events, finished, cancel = stream.events, stream.finished, stream.cancel

    def worker() -> None:
        lang_token = set_lang(request.lang)
        try:
            run_turn(session, request.message, request.lang, tshark_path, events.put, cancel=cancel)
        except TurnCancelled:
            pass
        except SessionGoneError:
            events.put(TurnEvent("error", {"code": "session_expired", "message": _session_gone()}))
        except AgentLimitError as exc:
            events.put(TurnEvent("error", {"code": "session_tokens", "message": str(exc)}))
        except (AIServiceError, AIUnavailableError) as exc:
            events.put(TurnEvent("error", {"code": "model", "message": str(exc)}))
        except Exception:
            logger.exception("Investigation turn failed")
            events.put(TurnEvent("error", {"code": "internal", "message": _generic_error()}))
        finally:
            reset_lang(lang_token)
            _workers.release()
            session.lock.release()
            events.put(finished)

    threading.Thread(target=worker, name="agent-turn", daemon=True).start()
    return stream


@router.post("/sessions/{session_id}/chat")
def session_chat(
    session_id: str,
    request: ChatRequest,
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> StreamingResponse:
    session = session_store.get(session_id, principal.tenant_id)
    if session is None:
        raise _not_found()
    if request.message == INVESTIGATE_SENTINEL and session.messages:
        raise HTTPException(status_code=409, detail=tr("La investigación inicial ya se hizo en esta sesión.", "The initial investigation was already done in this session."))
    if session.lock.locked():
        raise HTTPException(status_code=409, detail=tr("Hay una investigación en curso en esta sesión.", "An investigation is already running in this session."))
    if config.LLM_DEMO:
        if not session.lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail=tr("Hay una investigación en curso en esta sesión.", "An investigation is already running in this session."))
        return StreamingResponse(_demo_stream(session, request), media_type="text/event-stream", headers=_SSE_HEADERS)
    if not ai_available():
        raise HTTPException(status_code=503, detail=availability()["hint"])
    tshark_path = find_tshark()
    if tshark_path is None:
        raise HTTPException(status_code=503, detail=install_instructions())
    llm_budget.consume(principal.tenant_id)  # one question = one paid call for the daily caps
    return StreamingResponse(_start_turn(session, request, tshark_path), media_type="text/event-stream", headers=_SSE_HEADERS)
