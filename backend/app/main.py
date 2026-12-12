"""FastAPI application: HTTP layer over the analysis engine.

Kept deliberately thin — all analysis logic lives in ``app.analysis`` so the
future LLM layer (and any CLI) can reuse it without going through HTTP.
"""
from __future__ import annotations

import logging
import os
import re
import tempfile
import threading
import gzip
import zlib
from contextlib import asynccontextmanager
from typing import Awaitable, Callable, List, Optional

import zstandard
from fastapi import Depends, FastAPI, File, Form, HTTPException, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from starlette.requests import Request
from starlette.responses import JSONResponse

from . import __version__, config
from .analysis import analyze_pcap
from .auth import (
    Principal,
    analysis_concurrency,
    authenticate_authorization_header,
    require_api_token_no_rate_limit,
)
from .guards import client_ip, ip_limiter
from .agent.router import router as agent_router
from .jobs import JobCapacityError, job_store
from .llm.client import availability as ai_availability
from .llm.router import router as ai_router
from .models import AiVisibility, AnalysisResult
from .sessions import session_info, session_store
from .report import build_report
from .supabase_jobs import shared_job_store
from .agent import fields as ai_fields, masking as ai_masking
from .decode_as import DecodeAsError, parse_rules as parse_decode_as
from .tls_keylog import KeylogError, inject_keys, parse_keylog
from .tshark import (
    TsharkError,
    TsharkTimeoutError,
    find_tshark,
    install_instructions,
    tshark_version,
)
from .i18n import current_lang, lang_from_header, reset_lang, set_lang, tr

# Accepted capture magic numbers. Kept as an allowlist on purpose: it is a
# cheap defense-in-depth gate in front of tshark's dissector attack surface,
# so an obviously-wrong upload (an image, a PDF) is rejected before tshark ever
# parses it. tshark itself remains the authority on whether the bytes are a
# real capture.
#   - classic pcap, micro/nanosecond resolution, both endians
#   - pcapng section header block
#   - gzip: tshark reads .pcap.gz / .pcapng.gz natively (very common export)
#   - zstd: Wireshark 5.0 can save captures compressed with Zstandard. Not
#     every tshark build reads them (Ubuntu's 4.2 does not), so they are
#     decompressed here and tshark gets a plain capture.
_PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4",
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x4d\x3c\xb2\xa1",
    b"\x0a\x0d\x0d\x0a",  # pcapng section header block
    b"\x1f\x8b\x08\x00",  # gzip (deflate, no flags) — e.g. capture.pcap.gz
}

# gzip only pins the first two bytes + method; the 4th byte (flags) varies, so
# match on the 3-byte prefix for the gzip case.
_GZIP_PREFIX = b"\x1f\x8b\x08"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


def _looks_like_capture(head: bytes) -> bool:
    return head[:4] in _PCAP_MAGICS or head[:3] == _GZIP_PREFIX or head[:4] == _ZSTD_MAGIC


def _decompress_zstd(path: str) -> str:
    """Expand a .zst upload into a new temp file holding a pcap or pcapng.

    The expanded size is capped like gzip's, and the result must start with a
    pcap/pcapng magic: a zstd file wrapping anything else is rejected.
    """
    max_expanded = config.MAX_DECOMPRESSED_MB * 1024 * 1024
    out = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
    try:
        expanded = 0
        head = b""
        try:
            with open(path, "rb") as compressed, \
                    zstandard.ZstdDecompressor().stream_reader(compressed, read_across_frames=True) as reader:
                while chunk := reader.read(1024 * 1024):
                    expanded += len(chunk)
                    if expanded > max_expanded:
                        raise HTTPException(
                            status_code=413,
                            detail=tr("La captura zstd supera el máximo descomprimido de %d MB.", "The zstd capture exceeds the %d MB uncompressed maximum.")
                            % config.MAX_DECOMPRESSED_MB,
                        )
                    if len(head) < 4:
                        head += chunk[:4 - len(head)]
                    out.write(chunk)
        except zstandard.ZstdError as exc:
            raise HTTPException(
                status_code=400,
                detail=tr("El archivo zstd no contiene una captura comprimida válida.", "The zstd file does not contain a valid compressed capture."),
            ) from exc
        # _PCAP_MAGICS also lists gzip: a .gz inside a .zst is not accepted.
        if head[:4] not in _PCAP_MAGICS or head[:3] == _GZIP_PREFIX:
            raise HTTPException(
                status_code=400,
                detail=tr("El archivo zstd no contiene una captura .pcap o .pcapng.", "The zstd file does not contain a .pcap or .pcapng capture."),
            )
        out.close()
        return out.name
    except Exception:
        out.close()
        os.unlink(out.name)
        raise

@asynccontextmanager
async def lifespan(_: FastAPI):
    """Fail loudly (in logs) at startup when tshark is missing (CLAUDE.md)."""
    logger = logging.getLogger("uvicorn.error")
    tshark_path = find_tshark()
    if tshark_path is None:
        logger.error("tshark NO detectado — /analyze devolverá 503. %s",
                     install_instructions())
    else:
        logger.info("tshark detectado en %s", tshark_path)
    # Investigation sessions never survive a restart: purge leftovers and keep
    # expiring idle ones in the background.
    session_store.purge_orphans()
    stop_cleanup = threading.Event()

    def _sweep() -> None:
        while not stop_cleanup.wait(60):
            try:
                session_store.cleanup()
            except Exception:  # pragma: no cover - never let the sweeper die
                logger.exception("Error limpiando sesiones de investigación")

    threading.Thread(target=_sweep, name="session-cleanup", daemon=True).start()
    yield
    stop_cleanup.set()


app = FastAPI(
    title="PCAP Analyzer API",
    version=__version__,
    description="Análisis de capturas .pcap/.pcapng basado en tshark.",
    lifespan=lifespan,
    docs_url="/docs" if config.DOCS_ENABLED else None,
    redoc_url="/redoc" if config.DOCS_ENABLED else None,
    openapi_url="/openapi.json" if config.DOCS_ENABLED else None,
)

app.include_router(ai_router)
app.include_router(agent_router)


@app.middleware("http")
async def authenticate_api_requests(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Reject unauthenticated uploads before FastAPI parses multipart bodies."""
    path = request.url.path
    protected = (
        path in {"/analyze", "/analyze/async", "/report", "/diagnose", "/query"}
        or path.startswith("/jobs/")
    )
    if protected and request.method in {"GET", "POST"}:
        try:
            request.state.principal = authenticate_authorization_header(
                request.headers.get("authorization"),
                charge=not path.startswith("/jobs/"),
            )
        except HTTPException as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"detail": exc.detail},
                headers=exc.headers,
            )
    return await call_next(request)


# Registered after the auth middleware so it wraps it: errors raised there are
# already in the language the web app asked for.
@app.middleware("http")
async def set_request_language(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    token = set_lang(lang_from_header(request.headers.get("accept-language")))
    try:
        return await call_next(request)
    finally:
        reset_lang(token)


@app.middleware("http")
async def throttle_and_cap_body(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Per-IP throttle and body-size cap, applied before auth and parsing.

    Registered after ``authenticate_api_requests`` so it runs first (Starlette
    runs the last-added middleware outermost). Bots hitting any route are
    stopped here at no database or egress cost.
    """
    if request.method == "OPTIONS":
        return await call_next(request)
    ip = client_ip(request)
    path = request.url.path
    try:
        ip_limiter.check("all:" + ip, config.IP_MAX_REQUESTS_PER_MINUTE)
        if path in {"/analyze", "/analyze/async"}:
            ip_limiter.check("up:" + ip, config.IP_MAX_UPLOADS_PER_MINUTE)
    except HTTPException as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=exc.headers,
        )
    # Uploads may be MAX_UPLOAD_MB (+ multipart overhead); everything else is JSON.
    limit = (
        (config.MAX_UPLOAD_MB + 1) * 1024 * 1024
        if path in {"/analyze", "/analyze/async"}
        else 4 * 1024 * 1024
    )
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            too_big = int(declared) > limit
        except ValueError:
            too_big = True
        if too_big:
            return JSONResponse(
                status_code=413,
                content={"detail": "Cuerpo de la solicitud demasiado grande."},
            )
    elif request.method in {"POST", "PUT", "PATCH"}:
        return JSONResponse(
            status_code=411,
            content={"detail": "Se requiere Content-Length."},
        )
    return await call_next(request)


app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept-Language"],
)


@app.get("/ai/visibility", response_model=AiVisibility)
def ai_visibility() -> AiVisibility:
    """What the AI agent can read, from the very lists that enforce it.

    Public and static: it describes the product, not a capture.
    """
    return AiVisibility(
        header_prefixes=list(ai_fields.ALLOWED_PREFIXES),
        filter_prefixes=list(ai_fields.FILTER_EXTRA_PREFIXES),
        content_fields=list(ai_fields.CONTENT_FIELDS),
        query_hidden_fields=list(ai_fields.URL_FIELDS),
        hidden_info_protocols=list(ai_fields.SENSITIVE_INFO_PROTOCOLS),
        masked_headers=list(ai_masking.HEADERS),
        masked_parameters=list(ai_masking.PARAMS),
        masked_schemes=list(ai_masking.SCHEMES),
    )


@app.get("/health")
def health() -> dict:
    tshark_path = find_tshark()
    return {
        "status": "ok",
        "version": __version__,
        "tshark": {
            "available": tshark_path is not None,
            "path": tshark_path,
            "version": tshark_version(tshark_path) if tshark_path else None,
            "install_hint": None if tshark_path else install_instructions(),
        },
        "ai": ai_availability(),
        "auth": {
            "enabled": config.SUPABASE_ENABLED or bool(config.API_TOKENS),
            "mode": config.AUTH_MODE,
        },
        "shared_queue": config.SUPABASE_ENABLED,
        "max_upload_mb": config.MAX_UPLOAD_MB,
        "max_decompressed_mb": config.MAX_DECOMPRESSED_MB,
    }


def _attach_session(
    result: AnalysisResult, principal: Principal, pcap_path: str, filename: str
) -> None:
    """Keep the capture (encrypted) for the interactive investigation.

    No-op when sessions are disabled or in shared-queue mode, where the
    analysis runs in another process than the one answering the chat. The
    analysis response never fails because of the session.
    """
    if not config.SESSIONS_ENABLED or principal.auth_mode == "supabase":
        return
    try:
        session = session_store.create(principal.tenant_id, pcap_path, filename, result)
    except Exception:
        logging.getLogger("uvicorn.error").warning(
            "No se pudo crear la sesión de investigación; el análisis se devuelve sin ella.",
            exc_info=True,
        )
        return
    result.session = session_info(session)


def _decode_as_rules(raws: Optional[List[str]], principal: Principal) -> List[str]:
    """Validate the upload's "Decode As" rules before reading the capture."""
    try:
        rules = parse_decode_as(raws)
    except DecodeAsError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if rules and principal.auth_mode == "supabase":
        # The shared queue stores only the file; the hosted beta is retired.
        raise HTTPException(
            status_code=400,
            detail=tr("Las reglas «Decode As» solo funcionan en la instalación local.",
                      "Decode As rules only work in the local installation."),
        )
    return rules


def _keylog_lines(upload: Optional[UploadFile], principal: Principal) -> List[str]:
    """Usable lines of the optional TLS key log, read before the capture."""
    if upload is None:
        return []
    if principal.auth_mode == "supabase":
        raise HTTPException(
            status_code=400,
            detail=tr("El descifrado TLS solo funciona en la instalación local.",
                      "TLS decryption only works in the local installation."),
        )
    data = upload.file.read(config.MAX_TLS_KEYLOG_KB * 1024 + 1)
    if not data:
        return []
    try:
        return parse_keylog(data)
    except KeylogError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def _with_keys(tshark_path: str, pcap_path: str, lines: List[str]) -> str:
    """The capture with the TLS secrets embedded; the plain copy is removed."""
    if not lines:
        return pcap_path
    try:
        new_path = inject_keys(tshark_path, pcap_path, lines)
    except KeylogError as exc:
        os.unlink(pcap_path)
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception:
        os.unlink(pcap_path)
        raise
    os.unlink(pcap_path)
    return new_path


def _save_upload(file: UploadFile) -> str:
    """Stream the upload to a temp file enforcing size and magic checks."""
    max_bytes = config.MAX_UPLOAD_MB * 1024 * 1024
    total = 0
    is_gzip = is_zstd = False
    tmp = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
    try:
        first_chunk = True
        while True:
            chunk = file.file.read(1024 * 1024)
            if not chunk:
                break
            if first_chunk:
                if not _looks_like_capture(chunk):
                    raise HTTPException(
                        status_code=400,
                        detail=tr(
                            "El archivo no parece una captura válida. Se "
                            "aceptan .pcap, .pcapng y sus versiones comprimidas "
                            "con gzip (.gz) o zstd (.zst).",
                            "The file does not look like a valid capture. Accepted: "
                            ".pcap, .pcapng and their gzip (.gz) or zstd (.zst) "
                            "compressed versions.",
                        ),
                    )
                is_gzip = chunk[:3] == _GZIP_PREFIX
                is_zstd = chunk[:4] == _ZSTD_MAGIC
                first_chunk = False
            total += len(chunk)
            if total > max_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=tr("El archivo supera el máximo de %d MB.", "The file exceeds the %d MB maximum.") % config.MAX_UPLOAD_MB,
                )
            tmp.write(chunk)
        if total == 0:
            raise HTTPException(status_code=400, detail=tr("El archivo está vacío.", "The file is empty."))
        tmp.close()
        if is_gzip:
            expanded = 0
            max_expanded = config.MAX_DECOMPRESSED_MB * 1024 * 1024
            try:
                with gzip.open(tmp.name, "rb") as capture:
                    while chunk := capture.read(1024 * 1024):
                        expanded += len(chunk)
                        if expanded > max_expanded:
                            raise HTTPException(
                                status_code=413,
                                detail=tr("La captura gzip supera el máximo descomprimido de %d MB.", "The gzip capture exceeds the %d MB uncompressed maximum.")
                                % config.MAX_DECOMPRESSED_MB,
                            )
            except (OSError, EOFError, zlib.error) as exc:
                raise HTTPException(
                    status_code=400,
                    detail=tr("El archivo gzip no contiene una captura comprimida válida.", "The gzip file does not contain a valid compressed capture."),
                ) from exc
        if is_zstd:
            expanded_path = _decompress_zstd(tmp.name)
            os.unlink(tmp.name)
            return expanded_path
        return tmp.name
    except Exception:
        tmp.close()
        os.unlink(tmp.name)
        raise


@app.post("/analyze", response_model=AnalysisResult)
def analyze(
    file: UploadFile = File(...),
    decode_as: Optional[List[str]] = Form(None),
    tls_keylog: Optional[UploadFile] = File(None),
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> AnalysisResult:
    rules = _decode_as_rules(decode_as, principal)
    key_lines = _keylog_lines(tls_keylog, principal)
    tmp_path = None
    shared_lease_id = None
    local_slot_acquired = False
    try:
        tshark_path = find_tshark()
        if tshark_path is None:
            raise HTTPException(status_code=503, detail=install_instructions())
        tmp_path = _save_upload(file)
        tmp_path = _with_keys(tshark_path, tmp_path, key_lines)
        if principal.auth_mode == "supabase":
            if shared_job_store is None:
                raise HTTPException(
                    status_code=503,
                    detail=tr("La cola compartida no está configurada.", "The shared queue is not configured."),
                )
            shared_lease_id = shared_job_store.acquire_sync_slot(principal.tenant_id)
        else:
            analysis_concurrency.acquire(principal.tenant_id)
            local_slot_acquired = True
        size_bytes = os.path.getsize(tmp_path)
        filename = file.filename or "capture.pcap"
        result = analyze_pcap(
            tshark_path=tshark_path,
            pcap_path=tmp_path,
            original_filename=filename,
            size_bytes=size_bytes,
            decode_as=rules,
            tls_keys=len(key_lines),
        )
        _attach_session(result, principal, tmp_path, filename)
        return result
    except TsharkTimeoutError as exc:
        raise HTTPException(status_code=504, detail=str(exc))
    except TsharkError as exc:
        raise HTTPException(
            status_code=422,
            detail=tr("tshark no pudo procesar el archivo: %s", "tshark could not process the file: %s") % exc,
        )
    finally:
        if tmp_path is not None and os.path.exists(tmp_path):
            os.unlink(tmp_path)
        if shared_lease_id is not None and shared_job_store is not None:
            shared_job_store.release_sync_slot(shared_lease_id)
        if local_slot_acquired:
            analysis_concurrency.release(principal.tenant_id)


@app.post("/analyze/async", status_code=202)
def analyze_async(
    file: UploadFile = File(...),
    decode_as: Optional[List[str]] = Form(None),
    tls_keylog: Optional[UploadFile] = File(None),
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> dict:
    """Queue a capture for background analysis (large files)."""
    rules = _decode_as_rules(decode_as, principal)
    key_lines = _keylog_lines(tls_keylog, principal)
    tshark_path = find_tshark()
    if tshark_path is None:
        raise HTTPException(status_code=503, detail=install_instructions())

    tmp_path = _with_keys(tshark_path, _save_upload(file), key_lines)
    try:
        if principal.auth_mode == "supabase":
            if shared_job_store is None:
                raise HTTPException(
                    status_code=503,
                    detail=tr("La cola compartida no está configurada.", "The shared queue is not configured."),
                )
            job = shared_job_store.submit(
                local_path=tmp_path,
                filename=file.filename or "capture.pcap",
                size_bytes=os.path.getsize(tmp_path),
                owner_id=principal.user_id,
                tenant_id=principal.tenant_id,
            )
            try:
                os.unlink(tmp_path)
                tmp_path = None
            except OSError:
                logging.getLogger("uvicorn.error").error(
                    "No se pudo borrar la copia temporal tras almacenarla en Supabase."
                )
        else:
            job = job_store.submit(
                tshark_path=tshark_path,
                pcap_path=tmp_path,
                filename=file.filename or "capture.pcap",
                size_bytes=os.path.getsize(tmp_path),
                owner_id=principal.tenant_id,
                decode_as=rules,
                tls_keys=len(key_lines),
            )
    except JobCapacityError as exc:
        os.unlink(tmp_path)
        raise HTTPException(status_code=429, detail=str(exc))
    except Exception:
        os.unlink(tmp_path)
        raise
    return {"job_id": job.id, "status": job.status}


@app.get("/jobs/{job_id}")
def job_status(
    job_id: str,
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> dict:
    if principal.auth_mode == "supabase":
        job = (
            shared_job_store.get(job_id, tenant_id=principal.tenant_id)
            if shared_job_store is not None
            else None
        )
    else:
        job = job_store.get(job_id, owner_id=principal.tenant_id)
    if job is None:
        raise HTTPException(status_code=404, detail=tr("Trabajo no encontrado o expirado.", "Job not found or expired."))
    payload = {"job_id": job.id, "status": job.status, "filename": job.filename}
    if job.status == "done" and job.result is not None:
        payload["result"] = job.result.model_dump()
    elif job.status == "error":
        payload["error"] = job.error
    return payload


class ReportRequest(BaseModel):
    analysis: AnalysisResult
    diagnosis: Optional[str] = None


@app.post("/report")
def report(
    request: ReportRequest,
    _principal: Principal = Depends(require_api_token_no_rate_limit),
) -> Response:
    """Build the downloadable PDF report (Fase 4)."""
    pdf_bytes = build_report(request.analysis, request.diagnosis, lang=current_lang())
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", request.analysis.file.name)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="%s-%s.pdf"' % (tr("informe", "report"), safe_name)
        },
    )
