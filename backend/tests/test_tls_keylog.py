"""TLS decrypted locally with a key log file sent with the upload.

``fixtures/tls_https.pcapng`` holds five HTTPS requests to a throwaway local
test server (four to /api/orders answered 503, one to / answered 200), over
TLS 1.2 and 1.3; ``fixtures/tls_https.keys`` is the SSLKEYLOGFILE curl wrote
for them. The keys only open this capture.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from app import config
from app.analysis.engine import analyze_pcap
from app.tls_keylog import KeylogError, inject_keys, parse_keylog, tls_with_keys
from app.tshark import find_tshark

FIXTURES = Path(__file__).parent / "fixtures"
PCAP = FIXTURES / "tls_https.pcapng"
KEYS = FIXTURES / "tls_https.keys"

needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")


class TestParse:
    def test_keeps_only_key_lines(self):
        data = KEYS.read_bytes()
        lines = parse_keylog(b"# comment\n\n" + data + b"\nnot a key line\nCLIENT_RANDOM zz yy\n")
        assert len(lines) == len(set(data.decode().split("\n")) - {""})
        assert all(line.split(" ")[0] in ("CLIENT_RANDOM", "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                                          "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0",
                                          "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET")
                   for line in lines)

    def test_crlf_and_duplicates(self):
        line = "CLIENT_RANDOM " + "AB" * 32 + " " + "CD" * 48
        expected = "CLIENT_RANDOM " + "ab" * 32 + " " + "cd" * 48
        assert parse_keylog((line + "\r\n" + line + "\r\n").encode()) == [expected]

    def test_rejects_files_without_keys(self):
        with pytest.raises(KeylogError):
            parse_keylog(b"hello\nworld\n")
        with pytest.raises(KeylogError):
            parse_keylog(b"\x00\xff" * 100)

    def test_rejects_big_files(self, monkeypatch):
        monkeypatch.setattr(config, "MAX_TLS_KEYLOG_KB", 1)
        with pytest.raises(KeylogError):
            parse_keylog(KEYS.read_bytes())


@needs_tshark
class TestAnalysis:
    def test_without_keys_https_stays_opaque(self):
        result = analyze_pcap(find_tshark(), str(PCAP), "tls.pcapng", PCAP.stat().st_size)
        assert result.http_requests == []
        assert result.tls_decryption is None

    def test_with_keys_the_requests_and_errors_appear(self, tmp_path):
        tshark = find_tshark()
        path, count = tls_with_keys(tshark, str(PCAP), KEYS.read_bytes())
        try:
            result = analyze_pcap(tshark, path, "tls.pcapng", PCAP.stat().st_size, tls_keys=count)
        finally:
            os.unlink(path)
        statuses = sorted(r.status for r in result.http_requests)
        assert statuses == [200, 503, 503, 503, 503]
        assert result.tls_decryption is not None
        assert result.tls_decryption.keys == count
        assert result.tls_decryption.decrypted_streams == 5
        # The secrets block adds no packet: same count as the plain capture.
        plain = analyze_pcap(tshark, str(PCAP), "tls.pcapng", PCAP.stat().st_size)
        assert result.summary.packets == plain.summary.packets

    def test_key_file_never_stays_on_disk(self, tmp_path):
        tshark = find_tshark()
        work = tmp_path / "work"
        work.mkdir()
        path = inject_keys(tshark, str(PCAP), parse_keylog(KEYS.read_bytes()), directory=str(work))
        assert [p.suffix for p in work.iterdir()] == [".pcapng"]
        os.unlink(path)

    def test_missing_editcap(self, monkeypatch):
        monkeypatch.setattr("app.tls_keylog.find_editcap", lambda _tshark: None)
        with pytest.raises(KeylogError):
            inject_keys(find_tshark(), str(PCAP), parse_keylog(KEYS.read_bytes()))


@needs_tshark
class TestApi:
    def _post(self, client, keylog, path="/analyze"):
        files = {"file": ("https.pcapng", PCAP.read_bytes(), "application/octet-stream")}
        if keylog is not None:
            files["tls_keylog"] = ("sslkeys.log", keylog, "text/plain")
        return client.post(path, files=files)

    def test_analyze_with_keylog(self, client):
        response = self._post(client, KEYS.read_bytes())
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["tls_decryption"]["decrypted_streams"] == 5
        assert len(body["http_requests"]) == 5
        # The secrets never come back in the result.
        assert KEYS.read_text().split()[1] not in response.text

    def test_invalid_keylog_is_rejected(self, client):
        response = self._post(client, b"password=hunter2\n")
        assert response.status_code == 400
        assert "SSLKEYLOGFILE" in response.json()["detail"]
        assert "hunter2" not in response.text

    def test_async_with_keylog(self, client):
        response = self._post(client, KEYS.read_bytes(), "/analyze/async")
        assert response.status_code == 202, response.text
        job = None
        for _ in range(100):
            job = client.get("/jobs/%s" % response.json()["job_id"]).json()
            if job["status"] in ("done", "error"):
                break
            time.sleep(0.1)
        assert job["status"] == "done", job
        assert job["result"]["tls_decryption"]["decrypted_streams"] == 5

    def test_session_tools_see_the_decrypted_traffic(self, client):
        from app.agent.tools import ToolContext, filter_packets
        from app.sessions import session_store

        body = self._post(client, KEYS.read_bytes()).json()
        session = session_store.get(body["session"]["id"], session_store_principal(body))
        with session_store.decrypted_pcap(session) as path:
            ctx = ToolContext(session=session, pcap_path=path, tshark_path=find_tshark())
            result = filter_packets(ctx, "http.response.code == 503", ["frame.number"])
        assert not result.is_error, result.content
        assert len(result.content["rows"]) == 4


def session_store_principal(body):
    """The principal the test client's token maps to (single tenant in tests)."""
    from app.sessions import session_store

    sid = body["session"]["id"]
    return next(s.principal_id for s in session_store._sessions.values() if s.id == sid)
