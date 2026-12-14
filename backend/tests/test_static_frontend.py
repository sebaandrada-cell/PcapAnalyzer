"""The backend serves the built web app when FRONTEND_DIST is set (start-local.sh)."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.static_frontend import SECURITY_HEADERS, mount_frontend


@pytest.fixture()
def dist(tmp_path: Path) -> Path:
    root = tmp_path / "dist"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<html>app shell</html>")
    (root / "assets" / "index-abc123.js").write_text("console.log(1)")
    (root / "sample.pcap").write_bytes(b"\xd4\xc3\xb2\xa1")
    (tmp_path / "secret.txt").write_text("outside dist")
    return root


def _client(dist_dir: str) -> TestClient:
    app = FastAPI()

    @app.get("/health")
    def health() -> dict:
        return {"ok": True}

    @app.post("/analyze")
    def analyze() -> dict:
        return {"analyzed": True}

    mount_frontend(app, dist_dir)
    return TestClient(app)


def test_index_and_assets_are_served_with_security_headers(dist: Path) -> None:
    client = _client(str(dist))
    root = client.get("/")
    assert root.status_code == 200
    assert "app shell" in root.text
    for name, value in SECURITY_HEADERS.items():
        assert root.headers[name] == value
    assert root.headers["cache-control"] == "no-cache"

    asset = client.get("/assets/index-abc123.js")
    assert asset.status_code == 200
    assert asset.text == "console.log(1)"
    assert asset.headers["x-frame-options"] == "DENY"

    assert client.get("/sample.pcap").content == b"\xd4\xc3\xb2\xa1"


def test_client_side_routes_fall_back_to_index(dist: Path) -> None:
    client = _client(str(dist))
    response = client.get("/some/client/route")
    assert response.status_code == 200
    assert "app shell" in response.text


def test_missing_asset_is_404_not_the_app_shell(dist: Path) -> None:
    assert _client(str(dist)).get("/assets/index-old.js").status_code == 404


def test_api_routes_win_and_unknown_api_paths_stay_404(dist: Path) -> None:
    client = _client(str(dist))
    assert client.get("/health").json() == {"ok": True}
    assert client.post("/analyze").json() == {"analyzed": True}
    for path in ("/sessions/nope", "/jobs/x", "/ai/unknown", "/report"):
        response = client.get(path)
        assert response.status_code == 404, path
        assert "app shell" not in response.text


@pytest.mark.parametrize("path", ["/../secret.txt", "/%2e%2e/secret.txt", "/assets/../../secret.txt"])
def test_files_outside_dist_are_never_served(dist: Path, path: str) -> None:
    response = _client(str(dist)).get(path)
    assert "outside dist" not in response.text


def test_nothing_is_mounted_without_a_built_frontend(tmp_path: Path) -> None:
    app = FastAPI()
    assert mount_frontend(app, "") is False
    assert mount_frontend(app, str(tmp_path)) is False  # no index.html
    assert TestClient(app).get("/").status_code == 404


def test_default_app_serves_no_web_pages() -> None:
    """Docker (no FRONTEND_DIST): the API alone, exactly as before."""
    from app import config
    from app.main import app

    assert config.FRONTEND_DIST == ""
    assert TestClient(app).get("/").status_code == 404
