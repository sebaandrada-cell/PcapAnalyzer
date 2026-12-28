"""Command line analysis (app/cli.py): outputs, exit codes and privacy of the text."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from app import cli
from app.models import Issue
from app.tshark import find_tshark

BACKEND = Path(__file__).resolve().parents[1]
needs_tshark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")


def test_clean_and_markdown_escape_untrusted_text():
    assert cli.clean("a\nb\x07c d") == "a b c d"
    assert cli.md("[x](http://e) <b>|`") == "\\[x\\](http://e) \\<b\\>\\|\\`"
    assert cli.short_version("TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1).") == "4.2.2"


@needs_tshark
def test_summary_text_and_exit_code(sample_pcap, capsys):
    code = cli.main(["analyze", str(sample_pcap), "--lang", "es"])
    out = capsys.readouterr().out
    assert code == cli.EXIT_CRITICAL
    assert out.startswith("Análisis de sample.pcap")
    # Most severe first.
    first = next(line for line in out.splitlines() if line.startswith("- ["))
    assert first.startswith("- [CRÍTICO]")
    assert re.search(r"tshark \d+\.\d+", out)


@needs_tshark
def test_markdown_defaults_to_english_with_limit(sample_pcap, capsys):
    code = cli.main(["analyze", str(sample_pcap), "--markdown", "--limit", "1"])
    out = capsys.readouterr().out
    assert code == cli.EXIT_CRITICAL
    assert out.startswith("## Analysis of sample.pcap")
    assert "### Findings" in out
    assert out.count("\n- [") == 1
    assert "use --limit 0" in out
    assert "`10.0.0.1:34568 <-> 10.0.0.3:8443`" in out


@needs_tshark
def test_json_is_compact_unless_full(sample_pcap, capsys, tmp_path):
    cli.main(["analyze", str(sample_pcap), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert set(data) >= {"file", "summary", "capture_quality", "issues", "issues_by_severity", "exit_code"}
    assert "packet_list" not in data and "dns_queries" not in data
    assert data["exit_code"] == cli.EXIT_CRITICAL
    out_file = tmp_path / "full.json"
    cli.main(["analyze", str(sample_pcap), "--json", "--full", "-o", str(out_file)])
    assert capsys.readouterr().out == ""
    full = json.loads(out_file.read_text(encoding="utf-8"))
    assert "packet_list" in full and "session" not in full


def test_errors_exit_3(tmp_path, capsys):
    assert cli.main(["analyze", str(tmp_path / "missing.pcap")]) == cli.EXIT_ERROR
    not_capture = tmp_path / "notes.txt"
    not_capture.write_text("hola", encoding="utf-8")
    assert cli.main(["analyze", str(not_capture)]) == cli.EXIT_ERROR
    assert cli.main(["analyze", str(not_capture), "--full"]) == cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "No such file" in err


def test_exit_code_ignores_info():
    def issue(severity: str) -> Issue:
        return Issue(id=severity, type="x", severity=severity, title="t", detail="d")

    class Fake:
        issues = [issue("info")]

    assert cli.exit_code(Fake()) == cli.EXIT_OK  # type: ignore[arg-type]
    Fake.issues = [issue("info"), issue("warning")]
    assert cli.exit_code(Fake()) == cli.EXIT_WARNING  # type: ignore[arg-type]


@needs_tshark
def test_runs_as_a_module(sample_pcap):
    run = subprocess.run(
        [sys.executable, "-m", "app.cli", "analyze", str(sample_pcap), "--lang", "en", "--limit", "0"],
        cwd=BACKEND, capture_output=True, text=True, timeout=120,
    )
    assert run.returncode == cli.EXIT_CRITICAL
    assert run.stdout.startswith("Analysis of sample.pcap")
    assert run.stderr == ""
