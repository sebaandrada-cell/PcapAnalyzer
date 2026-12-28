"""Tests of start.sh and start.cmd / start.ps1 with a fake `docker`.

    python3 scripts/test_launchers.py

Each test copies the start files to a folder with a space in its name and puts a
fake `docker` first in PATH. No containers run, so it works on the Windows and
macOS machines of the CI, which have no Linux Docker. It covers what depends on
the system (shell, .env, permissions, messages, login link); the real stack is
checked by scripts/verify-bundle.sh.

On Windows it runs start.cmd (Windows PowerShell 5.1), start.ps1 with PowerShell
7 when it is installed, and start.sh with Git Bash. Elsewhere, start.sh, and
start.ps1 when `pwsh` is installed.
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
CODE = "c0de" * 16

FAKE_DOCKER = '''
import json, os, sys, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
args, mode, here = sys.argv[1:], os.environ["FAKE_DOCKER"], os.path.dirname(os.path.abspath(__file__))
asked = os.path.join(here, "asked")
if args[:2] == ["compose", "version"]:
    print("Docker Compose version v2")
elif args[:1] in (["info"], ["version"]):
    if mode == "closed":
        sys.exit("failed to connect to the docker API at npipe: check if the daemon is running")
    if mode == "denied":
        sys.exit("permission denied while trying to connect to the docker API")
    print("windows" if mode == "windows" else "linux")
elif args[:2] == ["compose", "exec"]:
    open(asked, "w").close()
    if mode == "old-image":
        sys.exit("No module named app.login_link")
    print("%s")
elif args == ["compose", "up", "--build"]:
    if mode == "up-fails":
        sys.exit(17)
    class Health(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.end_headers()
            self.wfile.write(json.dumps({"status": "ok", "tshark": {}}).encode())
        def log_message(self, *_): pass
    server = HTTPServer(("127.0.0.1", int(os.environ["PCAPANALYZER_PORT"])), Health)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    limit = time.time() + 40
    while not os.path.exists(asked) and time.time() < limit:
        time.sleep(0.2)
    time.sleep(3)  # let the script print the link
else:
    sys.exit("unexpected: %%r" %% (args,))
''' % CODE


def _git_bash() -> str | None:
    # Not shutil.which("bash"): on Windows that can be the WSL one.
    path = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "bin" / "bash.exe"
    return str(path) if path.is_file() else None


def launchers() -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    pwsh = shutil.which("pwsh")
    if WINDOWS:
        found["start.cmd"] = ["cmd.exe", "/d", "/c", "start.cmd"]
        if _git_bash():
            found["start.sh (Git Bash)"] = [str(_git_bash()), "./start.sh"]
    else:
        found["start.sh"] = ["./start.sh"]
    if pwsh:
        found["start.ps1 (PowerShell 7)"] = [pwsh, "-NoProfile", "-File", "start.ps1"]
    return found


class Launchers(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="pcap launch "))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _run(self, command: list[str], mode: str, app: Path | None = None) -> tuple[int, str, Path]:
        app = app or Path(tempfile.mkdtemp(prefix="app dir ", dir=self.tmp))
        for name in ("start.sh", "start.cmd", "start.ps1", ".env.example"):
            shutil.copy(REPO / name, app / name)
        shutil.copytree(REPO / "launcher", app / "launcher", dirs_exist_ok=True)
        fake = Path(tempfile.mkdtemp(prefix="bin", dir=self.tmp))
        path = os.environ["PATH"]
        if mode == "missing":
            path = os.pathsep.join(
                d for d in path.split(os.pathsep)
                if d and not any((Path(d) / n).exists() for n in ("docker", "docker.exe"))
            ) if WINDOWS else self._path_without_docker(fake)
        else:
            (fake / "fake.py").write_text(FAKE_DOCKER, encoding="utf-8")
            (fake / "docker.cmd").write_text('@"%s" "%%~dp0fake.py" %%*\n' % sys.executable)
            (fake / "docker").write_text(
                '#!/bin/sh\nexec "%s" "$(dirname "$0")/fake.py" "$@"\n' % Path(sys.executable).as_posix(), newline="\n")
            (fake / "docker").chmod(0o755)
            path = str(fake) + os.pathsep + path
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        env = {**os.environ, "PATH": path, "FAKE_DOCKER": mode, "PCAPANALYZER_PORT": str(port),
               "PCAPANALYZER_NO_BROWSER": "1", "PCAPANALYZER_NO_PAUSE": "1"}
        # A file, not a pipe: the process is reaped as soon as it ends, as in a
        # terminal, and that is how the background part of start.sh knows.
        log = fake / "output.txt"
        with log.open("wb") as output:
            done = subprocess.run(command, cwd=app, env=env, stdin=subprocess.DEVNULL, stdout=output,
                                  stderr=subprocess.STDOUT, timeout=60)
        return done.returncode, log.read_bytes().decode("utf-8", "replace"), app

    @staticmethod
    def _path_without_docker(where: Path) -> str:
        for name in ("sh", "bash", "env", "dirname", "uname", "chmod", "pwsh"):
            real = shutil.which(name)
            if real:
                (where / name).symlink_to(os.path.realpath(real))
        return str(where)

    def _each(self):
        for name, command in launchers().items():
            with self.subTest(launcher=name):
                yield name, command

    def test_starts_and_gives_a_one_time_link(self) -> None:
        for _name, command in self._each():
            status, out, app = self._run(command, "ok")
            self.assertEqual(status, 0, out)
            self.assertRegex(out, r"http://localhost:\d+/#login=" + CODE)
            raw = (app / ".env").read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "BOM in .env")
            token = re.search(rb"^API_TOKENS=([0-9a-f]{64})\r?$", raw, re.M)
            self.assertIsNotNone(token)
            self.assertNotIn(token.group(1).decode(), out, "the token must not be printed")
            # Everything else in .env.example is still there.
            expected = (REPO / ".env.example").read_text(encoding="utf-8").replace("API_TOKENS=", "", 1).split()
            self.assertEqual(raw.replace(b"API_TOKENS=" + token.group(1), b"", 1).decode("utf-8").split(), expected)
            self._assert_private(app / ".env")

    def _assert_private(self, path: Path) -> None:
        if not WINDOWS:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_cmd_limits_who_can_read_env(self) -> None:
        if not WINDOWS:
            self.skipTest("Windows permissions")
        _status, out, app = self._run(["cmd.exe", "/d", "/c", "start.cmd"], "ok")
        acl = subprocess.run(["icacls", str(app / ".env")], capture_output=True, text=True, check=True).stdout
        self.assertNotIn("(I)", acl, "inherited permissions")
        # OWNER RIGHTS is the same user; it comes with some temp folders.
        allowed = (os.environ["USERNAME"], "SYSTEM", "Administrators", "OWNER RIGHTS")
        entries = [line for line in acl.splitlines() if ":(" in line]
        self.assertGreaterEqual(len(entries), 3, acl + out)
        for line in entries:
            self.assertTrue(line.split(":(")[0].endswith(allowed), acl)

    def test_keeps_an_existing_env(self) -> None:
        for _name, command in self._each():
            app = Path(tempfile.mkdtemp(prefix="kept ", dir=self.tmp))
            mine = "own" * 8
            content = ("# ñandú\r\nAPI_TOKENS=%s\r\nLLM_DEMO=0\r\nMAX_UPLOAD_MB=50\r\n" % mine).encode()
            (app / ".env").write_bytes(content)
            status, out, _ = self._run(command, "ok", app)
            self.assertEqual(status, 0, out)
            self.assertEqual((app / ".env").read_bytes(), content)
            self.assertNotIn(mine, out)

    def test_docker_closed(self) -> None:
        for _name, command in self._each():
            status, out, app = self._run(command, "closed")
            self.assertEqual(status, 1, out)
            self.assertRegex(out, "installed but not (open|running)")
            self.assertNotIn("npipe", out)
            self.assertFalse((app / ".env").exists(), "nothing is created before the checks pass")

    def test_docker_missing(self) -> None:
        for _name, command in self._each():
            status, out, _ = self._run(command, "missing")
            self.assertEqual(status, 1, out)
            self.assertIn("Docker is not installed", out)

    def test_windows_containers(self) -> None:
        for name, command in self._each():
            if "start.sh" in name:
                continue
            status, out, _ = self._run(command, "windows")
            self.assertEqual(status, 1, out)
            self.assertIn("Switch to Linux containers", out)

    def test_user_without_permission(self) -> None:
        if WINDOWS:
            self.skipTest("Linux only")
        status, out, _ = self._run(["./start.sh"], "denied")
        self.assertEqual(status, 1, out)
        self.assertIn("usermod -aG docker", out)

    def test_without_a_code_it_still_says_where_the_app_is(self) -> None:
        for _name, command in self._each():
            _status, out, _ = self._run(command, "old-image")
            self.assertIn("API_TOKENS line", out)
            self.assertNotIn("#login=", out)

    def test_the_error_of_docker_is_the_exit_status(self) -> None:
        for _name, command in self._each():
            status, out, _ = self._run(command, "up-fails")
            self.assertEqual(status, 17, out)

    def test_line_endings(self) -> None:
        """Git for Windows must not turn the shell files into CRLF."""
        for name in ("start.sh", "start-local.sh", "launcher/browser.sh", "frontend/nginx.conf", "docker-compose.yml"):
            self.assertNotIn(b"\r", (REPO / name).read_bytes(), name)
        for name in ("start.cmd", "start.ps1"):
            data = (REPO / name).read_bytes()
            self.assertEqual(data.count(b"\n"), data.count(b"\r\n"), name)
        self.assertTrue((REPO / "start.ps1").read_bytes().startswith(b"\xef\xbb\xbf"), "5.1 needs the BOM")


if __name__ == "__main__":
    print("Launchers:", ", ".join(launchers()), flush=True)
    unittest.main(verbosity=2)
