"""Serve the built web app from the backend, for installs without Docker.

With Docker, nginx serves ``frontend/dist`` and proxies the API. ``start-local.sh``
runs only uvicorn, so the backend takes nginx's static role when
``FRONTEND_DIST`` points at a built frontend. Unset (the default, and the
Docker image), nothing is mounted and the API behaves exactly as before.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Dict, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

logger = logging.getLogger(__name__)

# Same headers nginx adds in frontend/nginx.conf.
SECURITY_HEADERS: Dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; "
        "frame-src https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), usb=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}

# Paths nginx proxies to the API. An unknown path under them is an API 404,
# never the web app's index.html.
API_PREFIXES = ("analyze", "health", "diagnose", "query", "report", "jobs", "sessions", "ai/", "login")


def _is_api_path(path: str) -> bool:
    return any(path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/") for p in API_PREFIXES)


def _resolve(dist: Path, path: str) -> Optional[Path]:
    """The file under ``dist`` for ``path``, or None (also for anything outside it)."""
    if not path:
        return None
    try:
        candidate = (dist / path).resolve()
    except (OSError, ValueError):
        return None
    try:
        candidate.relative_to(dist)
    except ValueError:
        return None
    return candidate if candidate.is_file() else None


def mount_frontend(app: FastAPI, dist_dir: str) -> bool:
    """Add a catch-all GET route serving ``dist_dir``. Call after every API route.

    Returns False (and mounts nothing) when ``dist_dir`` is empty or has no
    ``index.html``.
    """
    if not dist_dir:
        return False
    dist = Path(dist_dir).expanduser().resolve()
    index = dist / "index.html"
    if not index.is_file():
        logger.warning("FRONTEND_DIST=%s no tiene index.html: la web no se sirve.", dist)
        return False

    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def frontend(path: str) -> FileResponse:
        if _is_api_path(path):
            raise HTTPException(status_code=404, detail="Not Found")
        target = _resolve(dist, path)
        if target is None:
            if Path(path).suffix and not path.endswith(".html"):
                # A missing asset (old hashed bundle, typo): 404, not the app shell.
                raise HTTPException(status_code=404, detail="Not Found")
            target = index
        headers = dict(SECURITY_HEADERS)
        if target == index:
            headers["Cache-Control"] = "no-cache"
        return FileResponse(target, headers=headers)

    logger.info("Sirviendo la web desde %s", dist)
    return True
