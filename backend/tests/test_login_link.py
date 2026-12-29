"""One-time login code that the start scripts put in the address they open."""
from __future__ import annotations

import os
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import config, login_link


@pytest.fixture(autouse=True)
def _private_dir(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(config, "LOGIN_LINK_DIR", str(tmp_path / "login"))


def _exchange(client: TestClient, code: str, **headers: str):
    # No Authorization: the browser does not have the token yet.
    return client.post("/login/exchange", json={"code": code}, headers={"Authorization": "", **headers})


def test_a_code_gives_the_token_only_once(client: TestClient) -> None:
    code = login_link.create_code()
    first = _exchange(client, code)
    assert first.status_code == 200
    assert first.json() == {"token": "test-token"}
    assert first.headers["cache-control"] == "no-store"
    second = _exchange(client, code)
    assert second.status_code == 401
    assert "test-token" not in second.text


def test_an_expired_code_is_refused_and_removed(client: TestClient) -> None:
    code = login_link.create_code()
    (path,) = Path(config.LOGIN_LINK_DIR).iterdir()
    old = time.time() - config.LOGIN_LINK_TTL_S - 1
    os.utime(path, (old, old))
    assert _exchange(client, code).status_code == 401
    assert list(Path(config.LOGIN_LINK_DIR).iterdir()) == []


@pytest.mark.parametrize("code", ["0" * 64, "../" + "a" * 61, "A" * 64, "0" * 63 + "\n"])
def test_unknown_or_malformed_codes_are_refused(client: TestClient, code: str) -> None:
    login_link.create_code()
    assert _exchange(client, code).status_code == 401


def test_wrong_length_is_a_validation_error(client: TestClient) -> None:
    assert _exchange(client, "abc").status_code == 422


def test_simultaneous_uses_give_one_winner() -> None:
    code = login_link.create_code()
    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(login_link.redeem, [code] * 32)) == 1


def test_the_code_is_not_on_disk_and_files_are_private() -> None:
    code = login_link.create_code()
    directory = Path(config.LOGIN_LINK_DIR)
    (path,) = directory.iterdir()
    assert code not in path.name and path.read_bytes() == b""
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_creating_a_code_clears_the_expired_ones() -> None:
    login_link.create_code()
    (old_file,) = Path(config.LOGIN_LINK_DIR).iterdir()
    os.utime(old_file, (1, 1))
    login_link.create_code()
    assert not old_file.exists()


def test_no_exchange_without_a_local_token(client: TestClient, monkeypatch) -> None:
    code = login_link.create_code()
    monkeypatch.setattr(config, "SUPABASE_ENABLED", True)
    assert _exchange(client, code).status_code == 401


def test_the_command_prints_only_the_code(tmp_path: Path) -> None:
    env = {**os.environ, "API_TOKENS": "local-token", "AUTH_MODE": "token", "LOGIN_LINK_DIR": str(tmp_path / "cmd")}
    out = subprocess.run([sys.executable, "-m", "app.login_link"], env=env, capture_output=True, text=True, check=True)
    assert len(out.stdout.strip()) == 64
    assert "local-token" not in out.stdout + out.stderr
    env["API_TOKENS"] = ""
    assert subprocess.run([sys.executable, "-m", "app.login_link"], env=env, capture_output=True).returncode == 1
