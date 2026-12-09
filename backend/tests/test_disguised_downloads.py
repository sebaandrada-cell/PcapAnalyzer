"""Executables downloaded over clear-text HTTP under another type.

The body is matched by a tshark display filter: no byte of it may reach the
analysis result, and only captures with HTTP responses pay for the extra pass."""
from __future__ import annotations

import json

import pytest

from app import config
from app.analysis import engine
from app.analysis.engine import CaptureState, ExecutableDownload, analyze_pcap
from app.detectors import DETECTORS, disguised_downloads
from app.models import HttpRequestRow
from app.tshark import EXECUTABLE_DOWNLOAD_FIELDS, executable_download_filter, find_tshark

requires_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark no está instalado")


def _download(url, content_type, server="10.0.0.80", client="10.0.0.1", stream=0, frame=5):
    return ExecutableDownload(frame=frame, stream=stream, server=server, client=client,
                              content_type=content_type, url=url)


def _detect(*downloads):
    state = CaptureState()
    state.executable_downloads = list(downloads)
    return disguised_downloads.detect(state)


class TestClaims:
    def test_executable_behind_a_pdf_extension_is_reported(self):
        issues = _detect(_download("http://files.example/invoice.pdf", "application/octet-stream"))
        assert len(issues) == 1
        issue = issues[0]
        assert issue.type == "disguised_executable_download"
        assert issue.severity == "critical"
        assert issue.evidence["claimed"] == [".pdf"]
        assert issue.evidence["stream_ids"] == [0]
        assert ".pdf" in issue.title and "10.0.0.80" in issue.title
        assert issue.title_en and issue.detail_en

    def test_executable_behind_an_image_content_type_is_reported(self):
        issues = _detect(_download("http://files.example/cat", "image/jpeg"))
        assert issues[0].evidence["claimed"] == ["image/jpeg"]

    @pytest.mark.parametrize("url, content_type", [
        ("http://files.example/setup.exe", "application/x-msdownload"),
        ("http://files.example/setup.exe", "application/octet-stream"),
        ("http://files.example/download.php", "application/octet-stream"),
        ("http://files.example/get", ""),
        ("http://files.example/tool.dll", "application/vnd.microsoft.portable-executable"),
        ("http://files.example/", "application/octet-stream"),
    ])
    def test_honest_or_generic_downloads_are_not_reported(self, url, content_type):
        assert _detect(_download(url, content_type)) == []

    def test_one_issue_per_server_with_every_host_and_claim(self):
        issues = _detect(
            _download("http://a.example/x.pdf", "application/pdf", client="10.0.0.1", stream=1),
            _download("http://a.example/y.jpg", "image/jpeg", client="10.0.0.2", stream=2),
            _download("http://b.example/z.zip", "application/zip", server="10.0.0.90", stream=3),
        )
        assert [i.evidence["server"] for i in issues] == ["10.0.0.80", "10.0.0.90"]
        first = issues[0].evidence
        assert first["count"] == 2 and first["clients"] == ["10.0.0.1", "10.0.0.2"]
        assert first["claimed"] == [".pdf", ".jpg"] and first["stream_ids"] == [1, 2]

    def test_registered_with_demo_next_steps(self):
        from app.llm.demo import _NEXT_STEP_BY_TYPE, _NEXT_STEP_BY_TYPE_EN
        assert disguised_downloads in DETECTORS
        assert "disguised_executable_download" in _NEXT_STEP_BY_TYPE
        assert "disguised_executable_download" in _NEXT_STEP_BY_TYPE_EN


class TestSecondPass:
    def test_filter_reads_the_body_inside_tshark_and_no_field_carries_it(self):
        flt = executable_download_filter(64)
        assert "http.file_data[0:2] == 4d:5a" in flt and "len(http.file_data) >= 64" in flt
        payload_fields = ("http.file_data", "data", "tcp.payload", "media", "http.request.line")
        assert not any(f.startswith(payload_fields) for f in EXECUTABLE_DOWNLOAD_FIELDS)
        # tshark refuses to run when asked for a field it does not know, and 4.6
        # no longer has http.response_for.uri: only fields both 4.2 and 4.6 have.
        assert "http.response_for.uri" not in EXECUTABLE_DOWNLOAD_FIELDS

    def test_no_http_response_means_no_second_pass(self, monkeypatch):
        calls = []
        packet = {"frame_number": ["1"], "frame_time_epoch": ["1.0"], "frame_len": ["60"],
                  "frame_protocols": ["eth:ethertype:ip:udp"],
                  "ip_src": ["10.0.0.1"], "ip_dst": ["10.0.0.2"]}

        def fake(*args, **kwargs):
            calls.append(kwargs.get("display_filter"))
            return iter([packet])

        monkeypatch.setattr(engine, "iter_packets", fake)
        monkeypatch.setattr(engine, "tshark_version", lambda path: "test")
        analyze_pcap("tshark", "x.pcap", "x.pcap", 1)
        assert calls == [None]

    def test_matches_keep_the_claim_but_drop_the_query_string(self, monkeypatch):
        match = {"frame_number": ["9"], "ip_src": ["10.0.0.80"], "ip_dst": ["10.0.0.1"],
                 "tcp_stream": ["3"], "http_content_type": ["Image/JPEG; charset=binary"],
                 "http_request_in": ["7"]}
        monkeypatch.setattr(engine, "iter_packets", lambda *a, **k: iter([match]))
        state = CaptureState()
        state.http_by_frame[7] = HttpRequestRow(
            time=0.0, client="10.0.0.1", server="10.0.0.80", method="GET",
            host="files.example", uri="/cat.jpg?token=s3cret#x")
        engine.scan_executable_downloads("tshark", "x.pcap", state, 60)
        [download] = state.executable_downloads
        assert download.url == "http://files.example/cat.jpg"
        assert download.content_type == "image/jpeg"
        assert (download.frame, download.stream, download.server) == (9, 3, "10.0.0.80")

    def test_a_failing_second_pass_costs_only_this_finding(self, monkeypatch):
        from app.tshark import TsharkTimeoutError

        def boom(*args, **kwargs):
            raise TsharkTimeoutError("slow")
            yield  # pragma: no cover

        monkeypatch.setattr(engine, "iter_packets", boom)
        state = CaptureState()
        engine.scan_executable_downloads("tshark", "x.pcap", state, 60)
        assert state.executable_downloads == []
        assert "executable_downloads" in state.truncated_sections

    def test_cap_on_matches(self, monkeypatch):
        match = {"frame_number": ["9"], "ip_src": ["10.0.0.80"], "ip_dst": ["10.0.0.1"],
                 "http_content_type": ["image/png"]}
        monkeypatch.setattr(config, "MAX_EXECUTABLE_DOWNLOADS", 2)
        monkeypatch.setattr(engine, "iter_packets", lambda *a, **k: iter([match] * 5))
        state = CaptureState()
        engine.scan_executable_downloads("tshark", "x.pcap", state, 60)
        assert len(state.executable_downloads) == 2
        assert "executable_downloads" in state.truncated_sections


@requires_tshark
def test_real_capture_flags_only_the_disguised_downloads(tmp_path):
    from tests.pcap_builder import build_download_packets, write_pcap

    path = tmp_path / "downloads.pcap"
    write_pcap(str(path), build_download_packets())
    result = analyze_pcap(find_tshark(), str(path), "downloads.pcap", path.stat().st_size)

    issues = [i for i in result.issues if i.type == "disguised_executable_download"]
    assert len(issues) == 1
    evidence = issues[0].evidence
    # invoice.pdf (stream 0) and the gzip-encoded "image" (stream 3); not the honest
    # setup.exe, the real PDF or the short text file that happens to start with "MZ".
    assert evidence["stream_ids"] == [0, 3]
    assert evidence["claimed"] == [".pdf", "image/jpeg"]
    urls = [d["url"] for d in evidence["downloads"]]
    assert urls == ["http://files.example/invoice.pdf", "http://files.example/cat"]
    assert "executable_downloads" not in result.meta.truncated_sections

    dumped = result.model_dump_json()
    assert "This program cannot be run" not in dumped
    assert "s3cret" not in json.dumps(evidence)
