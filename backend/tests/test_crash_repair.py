"""Captures with a packet that makes tshark crash (app/crash_repair.py).

A wrapper around the real tshark kills itself when it reaches a packet that
contains MARK, as a dissector bug would, so the tests do not depend on which
bugs the installed version has.
"""
from __future__ import annotations

import glob
import os
import shutil
import sys
import time

import pytest

from app import config, crash_repair
from app.analysis import analyze_pcap
from app.analysis.two_points import FIELDS as POINT_FIELDS
from app.analysis.two_points import HEADER_PROTOCOLS, compare_points
from app.tshark import TsharkCrashError, TsharkError, find_tshark, iter_packets
from tests.pcap_builder import MAC_A, MAC_B, dns_query, dns_response, udp, write_pcap
from tests.test_two_points import _scenario

pytestmark = pytest.mark.skipif(find_tshark() is None, reason="tshark not installed")

MARK = b"CRASHTSHARK"

_WRAPPER = """#!%(python)s
import os, signal, subprocess, sys
real, args = %(real)r, sys.argv[1:]
bad = b""
if "-r" in args and not (%(headers_ok)r and "--only-protocols" in args):
    bad = subprocess.run(
        [real, "-r", args[args.index("-r") + 1], "-n", "-Y", 'frame contains "%(mark)s"',
         "-T", "fields", "-e", "frame.number"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
if not bad.split():
    os.execv(real, [real] + args)
before = int(bad.split()[0]) - 1
if before:
    subprocess.run([real] + args + ["-c", str(before)])
os.kill(os.getpid(), signal.%(signal)s)
"""


def _crashing_tshark(folder, signal: str = "SIGSEGV", headers_ok: bool = True) -> str:
    """``headers_ok``: the bug is in an application protocol, so a pass that only
    dissects the headers survives."""
    real = os.path.realpath(find_tshark())
    folder.mkdir()
    path = folder / "tshark"
    path.write_text(_WRAPPER % {"python": sys.executable, "real": real,
                                "mark": MARK.decode(), "signal": signal,
                                "headers_ok": headers_ok})
    path.chmod(0o755)
    for tool in ("editcap", "mergecap"):
        os.symlink(os.path.join(os.path.dirname(find_tshark()), tool), folder / tool)
    return str(path)


def _frame(src, dst, sport, dport, payload):
    return MAC_B + MAC_A + b"\x08\x00" + udp(src, dst, sport, dport, payload)


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    """Temporary files go to a folder of their own, to see what is left behind."""
    folder = tmp_path / "tmp"
    folder.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(folder))
    return folder


def _capture(path, bad=(2, 5)):
    packets = []
    for i in range(8):
        if i + 1 in bad:
            frame = _frame("10.0.0.9", "10.0.0.8", 5000, 5001, MARK + b"x" * 40)
        elif i % 2 == 0:
            frame = _frame("10.0.0.1", "10.0.0.2", 40000 + i, 53, dns_query(i, "a%d.example" % i))
        else:
            frame = _frame("10.0.0.2", "10.0.0.1", 53, 40000 + i - 1,
                           dns_response(i - 1, "a%d.example" % (i - 1), "192.0.2.1"))
        packets.append((1000.0 + i, frame))
    write_pcap(str(path), packets)
    return path


def _analyze(tshark, path, **kwargs):
    return analyze_pcap(tshark, str(path), path.name, path.stat().st_size, **kwargs)


def _crash_note(result):
    return next((n for n in result.capture_quality.notes if n.code == "tshark_crash"), None)


def test_the_rest_of_the_capture_is_analysed(tmp_path, workdir):
    path = _capture(tmp_path / "odd.pcap")
    before = path.read_bytes()
    result = _analyze(_crashing_tshark(tmp_path / "bin"), path)
    assert result.summary.packets == 8
    # Frame numbers are still the ones of the user's file.
    assert [row.number for row in result.packet_list.rows] == list(range(1, 9))
    assert {q.name for q in result.dns_queries} >= {"a0.example", "a2.example", "a6.example"}
    note = _crash_note(result)
    assert "2, 5" in note.detail and "2, 5" in note.detail_en
    # The blanked packets are not blamed on the capture.
    assert result.capture_quality.truncated_frames == 0
    assert path.read_bytes() == before and os.listdir(workdir) == []


@pytest.mark.parametrize("bad", [(1,), (8,)])
def test_first_or_last_packet(tmp_path, workdir, bad):
    result = _analyze(_crashing_tshark(tmp_path / "bin"), _capture(tmp_path / "odd.pcap", bad))
    assert result.summary.packets == 8 and str(bad[0]) in _crash_note(result).detail


def test_normal_captures_have_no_note(tmp_path, workdir):
    result = _analyze(_crashing_tshark(tmp_path / "bin"), _capture(tmp_path / "ok.pcap", bad=()))
    assert _crash_note(result) is None


def test_a_cut_capture_keeps_its_own_note(tmp_path, workdir):
    path = _capture(tmp_path / "cut.pcap")
    path.write_bytes(path.read_bytes()[:-5])
    result = _analyze(_crashing_tshark(tmp_path / "bin"), path)
    assert result.summary.packets == 7
    assert {"cut_short", "tshark_crash"} <= {n.code for n in result.capture_quality.notes}


def test_too_many_crashing_packets_is_the_old_error(tmp_path, workdir, monkeypatch):
    monkeypatch.setattr(config, "TSHARK_MAX_CRASH_PACKETS", 1)
    with pytest.raises(TsharkCrashError) as exc:
        _analyze(_crashing_tshark(tmp_path / "bin"), _capture(tmp_path / "odd.pcap"))
    assert "señal 11" in str(exc.value) and os.listdir(workdir) == []


def test_out_of_memory_is_not_retried(tmp_path, workdir, monkeypatch):
    monkeypatch.setattr(crash_repair, "_packets_before_crash",
                        lambda *a: pytest.fail("a SIGKILL must not be retried"))
    with pytest.raises(TsharkError):
        _analyze(_crashing_tshark(tmp_path / "bin", "SIGKILL"), _capture(tmp_path / "odd.pcap"))


def test_the_session_keeps_the_readable_copy(tmp_path, workdir):
    kept = []
    tshark = _crashing_tshark(tmp_path / "bin")
    _analyze(tshark, _capture(tmp_path / "odd.pcap"), on_repaired=kept.append)
    assert len(kept) == 1 and os.stat(kept[0]).st_mode & 0o077 == 0
    # A later pass over the copy does not crash.
    again = analyze_pcap(tshark, kept[0], "odd.pcap", 1)
    assert again.summary.packets == 8 and _crash_note(again) is None


def test_upload_and_investigation_session(client, tmp_path, workdir, monkeypatch):
    monkeypatch.setenv(config.TSHARK_PATH_ENV, _crashing_tshark(tmp_path / "bin"))
    headers = {"Authorization": "Bearer test-token"}
    path = _capture(tmp_path / "odd.pcap")
    with open(path, "rb") as handle:
        response = client.post("/analyze", files={"file": ("odd.pcap", handle)}, headers=headers)
    assert response.status_code == 200, response.text
    session = response.json()["session"]["id"]
    found = client.post("/sessions/%s/packets" % session, json={"filter": "dns"}, headers=headers)
    assert found.status_code == 200, found.text
    assert [row["number"] for row in found.json()["rows"]] == [1, 3, 4, 6, 7, 8]
    assert [name for name in glob.glob(str(workdir / "*")) if os.path.isfile(name)] == []


def test_tls_keys_survive_the_copy(tmp_path, workdir):
    from app.tls_keylog import inject_keys, parse_keylog
    from tests.test_tls_keylog import KEYS, PCAP

    keyed = inject_keys(find_tshark(), str(PCAP), parse_keylog(KEYS.read_bytes()), directory=str(tmp_path))
    editcap, mergecap = (shutil.which(t) or os.path.join(os.path.dirname(find_tshark()), t)
                         for t in ("editcap", "mergecap"))
    target = str(tmp_path / "copy.pcapng")
    crash_repair._blank_frame(editcap, mergecap, keyed, target, 1, str(workdir), time.monotonic() + 60)
    whole = analyze_pcap(find_tshark(), keyed, "k", 1, tls_keys=1)
    copy = analyze_pcap(find_tshark(), target, "k", 1, tls_keys=1)
    assert whole.tls_decryption.decrypted_streams > 0
    assert copy.tls_decryption.decrypted_streams == whole.tls_decryption.decrypted_streams


def test_mcp_server_keeps_and_deletes_the_copy(tmp_path, workdir):
    from app.mcp_tools import LocalCaptures

    tshark = _crashing_tshark(tmp_path / "bin")
    captures = LocalCaptures(tshark, roots=[str(tmp_path)])
    analysed = captures.analyze(str(_capture(tmp_path / "odd.pcap")))
    assert analysed["summary"]["packets"] == 8
    assert len(os.listdir(workdir)) == 1
    captures.close()
    assert os.listdir(workdir) == [] and (tmp_path / "odd.pcap").exists()


def test_background_job(client, tmp_path, workdir, monkeypatch):
    monkeypatch.setenv(config.TSHARK_PATH_ENV, _crashing_tshark(tmp_path / "bin"))
    headers = {"Authorization": "Bearer test-token"}
    with open(_capture(tmp_path / "odd.pcap"), "rb") as handle:
        job = client.post("/analyze/async", files={"file": ("odd.pcap", handle)}, headers=headers).json()
    for _ in range(200):
        state = client.get("/jobs/%s" % job["job_id"], headers=headers).json()
        if state["status"] in ("done", "error"):
            break
        time.sleep(0.1)
    assert state["status"] == "done", state
    assert [n["code"] for n in state["result"]["capture_quality"]["notes"]].count("tshark_crash") == 1


# ---------------------------------------------------- two capture points

def _mark(packets, *indexes):
    """The same packets, with the payload of some of them crashing tshark."""
    marked = [(t, frame.replace(b"x" * len(MARK), MARK, 1) if i in indexes else frame)
              for i, (t, frame) in enumerate(packets)]
    assert [i for i, (_, frame) in enumerate(marked) if MARK in frame] == sorted(indexes)
    return marked


def _with_payload(packets):
    return [i for i, (_, frame) in enumerate(packets) if b"x" * 100 in frame]


def _compare(tshark, tmp_path, a, b):
    write_pcap(str(tmp_path / "a.pcap"), a)
    write_pcap(str(tmp_path / "b.pcap"), b)
    return compare_points(tshark, str(tmp_path / "a.pcap"), str(tmp_path / "b.pcap"), "a.pcap", "b.pcap")


@pytest.mark.parametrize("nat", [False, True])
def test_a_crashing_packet_is_not_taken_for_a_lost_one(tmp_path, workdir, nat):
    a, b = _scenario(nat=nat, offset=5.0, lost_ids={13})
    clean = _compare(find_tshark(), tmp_path, a, b)
    tshark = _crashing_tshark(tmp_path / "bin")
    only_b = _compare(tshark, tmp_path, a, _mark(b, *_with_payload(b)[2:4]))
    assert only_b == clean and only_b.lost_a_to_b == 1
    # The fourth data segment (IP ID 13) is the one that never reaches B.
    lost_one = _compare(tshark, tmp_path, _mark(a, _with_payload(a)[3]), b)
    assert lost_one == clean
    assert os.listdir(workdir) == []


def test_headers_alone_give_the_same_fields(tmp_path):
    a, _ = _scenario(nat=False, offset=0.0)
    vlan = [(t, frame[:12] + b"\x81\x00\x00\x0a" + frame[12:]) for t, frame in a]
    write_pcap(str(tmp_path / "a.pcap"), a + vlan)
    whole, headers = (
        list(iter_packets(find_tshark(), str(tmp_path / "a.pcap"), fields=POINT_FIELDS, only_protocols=only))
        for only in (None, HEADER_PROTOCOLS))
    assert whole == headers and any("tcp_options_mss_val" in layers for layers in headers)


def test_packets_whose_headers_crash_too_are_reported(tmp_path, workdir):
    a, b = _scenario(nat=False, offset=5.0)
    bad = _with_payload(b)[4]
    result = _compare(_crashing_tshark(tmp_path / "bin", headers_ok=False), tmp_path, a, _mark(b, bad))
    assert result.point_a.unreadable_frames == []
    assert result.point_b.unreadable_frames == [bad + 1]
    assert result.point_b.packets == len(b) - 1
    assert os.listdir(workdir) == []


def test_two_points_with_too_many_crashing_packets(tmp_path, workdir, monkeypatch):
    monkeypatch.setattr(config, "TSHARK_MAX_CRASH_PACKETS", 1)
    a, b = _scenario(nat=False, offset=0.0)
    with pytest.raises(TsharkCrashError):
        _compare(_crashing_tshark(tmp_path / "bin"), tmp_path, a, _mark(b, *_with_payload(b)[:2]))
    assert os.listdir(workdir) == []


def test_crashing_packets_past_the_packet_limit_are_not_added(tmp_path, workdir, monkeypatch):
    a, b = _scenario(nat=False, offset=0.0)
    tshark = _crashing_tshark(tmp_path / "bin")
    first, last = _with_payload(b)[0], _with_payload(b)[-1]
    monkeypatch.setattr(config, "TWO_POINTS_MAX_PACKETS", first + 3)
    result = _compare(tshark, tmp_path, a, _mark(b, first, last))
    assert result.truncated and result.point_b.unreadable_frames == []
    assert result.point_b.end_epoch < b[last][0]


def test_two_points_endpoint(client, tmp_path, workdir, monkeypatch):
    monkeypatch.setenv(config.TSHARK_PATH_ENV, _crashing_tshark(tmp_path / "bin"))
    a, b = _scenario(nat=False, offset=1.0, lost_ids={15})
    write_pcap(str(tmp_path / "a.pcap"), a)
    write_pcap(str(tmp_path / "b.pcap"), _mark(b, _with_payload(b)[0]))
    with open(tmp_path / "a.pcap", "rb") as fa, open(tmp_path / "b.pcap", "rb") as fb:
        response = client.post("/compare-points", files={"point_a": ("a", fa), "point_b": ("b", fb)},
                               headers={"Authorization": "Bearer test-token"})
    assert response.status_code == 200, response.text
    assert response.json()["lost_a_to_b"] == 1
    assert [name for name in glob.glob(str(workdir / "*")) if os.path.isfile(name)] == []
