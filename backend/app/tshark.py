"""tshark discovery and streaming JSON invocation (no pyshark).

Packets are read with ``tshark -T ek`` (newline-delimited JSON) restricted to
the exact fields the engine needs via ``-e``, which keeps a single pass fast
and memory-flat even for large captures. In ek output field names use
underscores instead of dots and values arrive as lists of strings
(booleans as "True"/"False").
"""
from __future__ import annotations

import json
import os
import selectors
import shutil
import subprocess
import sys
import time
from typing import Callable, Iterator, List, Optional

from . import config
from .decode_as import decode_as_args
from .i18n import tr

_TSHARK_CANDIDATES = [
    "/opt/homebrew/bin/tshark",
    "/usr/local/bin/tshark",
    "/usr/bin/tshark",
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    r"C:\Program Files\Wireshark\tshark.exe",
]

# Every field the analysis engine consumes. Adding a detector usually means
# adding its fields here and handling them in analysis/engine.py.
FIELDS: List[str] = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.cap_len",
    "frame.protocols",
    "_ws.col.protocol",
    "_ws.col.info",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "ip.id",
    "ip.proto",
    "ip.len",
    "ip.flags.mf",
    "ip.flags.df",
    "ip.frag_offset",
    "tcp.stream",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.len",
    "tcp.options.mss_val",
    # Options the SYN offers and the SYN-ACK accepts (detectors/tcp_options.py)
    "tcp.options.wscale.shift",
    "tcp.options.sack_perm",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.reset",
    "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission",
    "tcp.analysis.zero_window",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.out_of_order",
    "tcp.analysis.lost_segment",
    "tcp.analysis.ack_lost_segment",
    "tcp.analysis.window_full",
    "tcp.analysis.window_update",
    "tcp.analysis.keep_alive",
    "tcp.analysis.zero_window_probe",
    "tcp.analysis.ack_rtt",
    "tcp.flags.fin",
    "tcp.flags.push",
    "tcp.seq",
    "tcp.ack",
    "tcp.window_size",
    "tcp.options.timestamp.tsval",
    "tcp.options.sack_re",
    "ip.ttl",
    "icmpv6.code",
    "dns.a",
    "dns.aaaa",
    "_ws.expert.message",
    "_ws.expert.severity",
    "_ws.expert.group",
    "udp.stream",
    "udp.srcport",
    "udp.dstport",
    "dns.id",
    "dns.flags.response",
    "dns.qry.name",
    "dns.flags.rcode",
    "tls.alert_message.level",
    "tls.alert_message.desc",
    "http.request.method",
    "http.host",
    "http.request.uri",
    "http.response.code",
    "http.time",
    "tls.handshake.type",
    "tls.handshake.version",
    "tls.record.version",
    # Where application data starts (analysis/turns.py)
    "tls.record.content_type",
    "tls.record.opaque_type",
    "tls.handshake.extensions_server_name",
    "tls.handshake.ciphersuite",
    # Raw DER of each certificate, parsed in analysis/certs.py (server only).
    "tls.handshake.certificate",
    "icmp.type",
    "icmp.code",
    "icmp.mtu",
    "icmpv6.type",
    "icmpv6.nd.ra.router_lifetime",
    "icmpv6.mtu",
    "esp.spi",
    "ip.fragment.overlap.conflict",
    "ftp.request.command",
    "pop.request.command",
    "imap.request.command",
    "smtp.req.command",
    "http.authbasic",
    "snmp.version",
    "isakmp.exchangetype",
    "isakmp.rspi",
    "isakmp.flag_r",
    "wg.type",
    "openvpn.opcode",
    "arp.src.proto_ipv4",
    "arp.src.hw_mac",
    "arp.opcode",
    "arp.dst.proto_ipv4",
    "dhcp.id",
    "dhcp.option.dhcp",
    "dhcp.hw.mac_addr",
    "dhcp.ip.your",
    "dhcp.option.hostname",
    "dhcp.option.dhcp_server_id",
    # RADIUS / EAP / 802.1X (analysis/auth.py). User-Name and Calling-Station-Id
    # are hashed on arrival and never kept in clear.
    "radius.code",
    "radius.id",
    "radius.authenticator",
    "radius.User_Name",
    "radius.Calling_Station_Id",
    "radius.Message_Authenticator",
    "radius.Error_Cause",
    "eap.code",
    "eap.type",
    "eap.desired_type",
    "eapol.type",
    # Windows logon failures (analysis/winauth.py). The Kerberos client name is
    # hashed on arrival; the LDAP message is only scanned for the AD sub-code.
    "kerberos.msg_type",
    "kerberos.error_code",
    "kerberos.CNameString",
    "smb2.cmd",
    "smb2.nt_status",
    "ldap.protocolOp",
    "ldap.resultCode",
    "ldap.errorMessage",
    "eth.src",
    "eth.dst",
    # Where the capture was plugged in (analysis/topology.py). The LLDP system
    # description and CDP software version are left out on purpose.
    "lldp.chassis.id.mac",
    "lldp.port.id",
    "lldp.port.id.mac",
    "lldp.port.desc",
    "lldp.tlv.system.name",
    "lldp.ieee.802_1.port_vlan.id",
    "lldp.mgn.addr.ip4",
    "cdp.deviceid",
    "cdp.portid",
    "cdp.platform",
    "cdp.native_vlan",
    "cdp.nrgyz.ip_address",
    "dhcp.option.router",
    "dhcp.option.domain_name_server",
    # Network instability (analysis/stability.py)
    "stp.type",
    "stp.flags.tc",
    "stp.bridge.hw",
    "hsrp.opcode",
    "hsrp.state",
    "hsrp.group",
    "hsrp.virt_ip",
    "hsrp2.opcode",
    "hsrp2.state",
    "hsrp2.group",
    "hsrp2.virt_ip",
    "vrrp.virt_rtr_id",
    "vrrp.prio",
    "vrrp.ip_addr",
    "ospf.msg",
    "ospf.srcrouter",
    # Network or server? (analysis/response_split.py)
    "tcp.analysis.initial_rtt",
    "smb2.time",
    "ldap.time",
    # VoIP (analysis/voip.py). The Call-ID is hashed on arrival; From/To are
    # not requested.
    "sip.Method",
    "sip.Status-Code",
    "sip.CSeq.method",
    "sip.Call-ID",
    # Wi-Fi in monitor mode (analysis/wifi.py). No SSID, no frame body.
    "wlan.fc.type",
    "wlan.fc.type_subtype",
    "wlan.fc.retry",
    "wlan.ta",
    "wlan.sa",
    "wlan.ra",
    "wlan.da",
    "wlan.fixed.reason_code",
    "wlan.fixed.status_code",
    "wlan_radio.signal_dbm",
    "wlan_radio.channel",
    "wlan_radio.data_rate",
    "wlan.fixed.auth.alg",
    "wlan.qbss.cu",
    "wlan.qbss.scount",
    # Only the Key Information bits of EAPOL-Key frames: never the nonces or
    # the MIC, which would let anyone try to crack the WPA passphrase offline.
    "wlan_rsna_eapol.keydes.key_info",
    # NTP and HTTP redirects (analysis/services.py). Only the Location header,
    # whose query string is dropped on arrival.
    "ntp.flags.mode",
    "ntp.stratum",
    "ntp.refid",
    "ntp.rec",
    "ntp.xmt",
    "http.location",
    # Requests nobody answers and refusals in the protocol's own words
    # (analysis/requests.py). Codes only: no SNMP community, no SQL text. The
    # SMTP reply text is read for its enhanced status code (5.7.1) and dropped.
    "icmp.ident",
    "icmp.seq",
    "icmpv6.echo.identifier",
    "icmpv6.echo.sequence_number",
    "icmpv6.nd.ra.flag.m",
    "icmpv6.nd.ra.flag.o",
    "dhcpv6.msgtype",
    "dhcpv6.xid",
    "bgp.type",
    "bgp.notify.major_error",
    "bgp.notify.minor_error_open",
    "bgp.notify.minor_error_cease",
    "smtp.response.code",
    "smtp.rsp.parameter",
    "tds.error.number",
    "tds.7login.option_flags2",  # bit 0x80: the client asks for Windows authentication
    "mysql.error_code",
    "pgsql.code",
]
# What one row of the packet list needs (analysis.engine.build_packet_row).
ROW_FIELDS: List[str] = [
    "frame.number", "frame.time_epoch", "frame.len", "frame.protocols",
    "_ws.col.protocol", "_ws.col.info",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "ip.ttl",
    "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.len", "tcp.seq", "tcp.ack",
    "tcp.window_size",
    "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.reset", "tcp.flags.fin", "tcp.flags.push",
    "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission", "tcp.analysis.zero_window",
    "tcp.analysis.duplicate_ack", "tcp.analysis.out_of_order",
    "tcp.analysis.lost_segment", "tcp.analysis.window_full",
    "tcp.analysis.window_update", "tcp.analysis.keep_alive",
    "tcp.analysis.zero_window_probe", "tcp.analysis.ack_rtt",
    "_ws.expert.message", "_ws.expert.severity", "_ws.expert.group",
    "udp.srcport", "udp.dstport",
]
# Second, filtered pass for HTTP responses carrying a Windows executable
# (analysis.engine.scan_executable_downloads). The body is matched inside tshark
# by the display filter: none of these fields carries a byte of it. The URL
# comes from the request row of the main pass (http.request_in): tshark 4.6
# dropped http.response_for.uri, and asking for it makes tshark refuse to run.
EXECUTABLE_DOWNLOAD_FIELDS: List[str] = [
    "frame.number", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.stream",
    "http.content_type", "http.request_in",
]


def executable_download_filter(min_bytes: int) -> str:
    """Responses whose (de-chunked, decompressed) body starts with "MZ"."""
    return "http.response && len(http.file_data) >= %d && http.file_data[0:2] == 4d:5a" % (
        max(2, int(min_bytes)))


MAX_EK_LINE_BYTES = 1024 * 1024


class TsharkNotFoundError(RuntimeError):
    pass


class TsharkError(RuntimeError):
    pass


class TsharkCrashError(TsharkError):
    """tshark was killed by a signal."""

    def __init__(self, message: str, signal: int) -> None:
        super().__init__(message)
        self.signal = signal


class TsharkTimeoutError(TsharkError):
    pass


# What every Wireshark tool prints when the file ends inside a packet: the
# capture was stopped abruptly, the disk filled up, or it was copied while
# still being written. Every packet before the cut is fine.
_CUT_SHORT = "cut short in the middle of a packet"


def is_cut_short(stderr: str) -> bool:
    return _CUT_SHORT in stderr


def clean_stderr(stderr: str, pcap_path: str) -> str:
    """tshark's complaint without the "running as root" notice (always there
    in Docker) and without the temporary path of the upload."""
    lines = [line.strip() for line in stderr.splitlines()
             if line.strip() and not line.startswith("Running as user")]
    return "\n".join(lines).replace(pcap_path, os.path.basename(pcap_path))[:500]


def _exit_error(returncode: int, stderr: str, pcap_path: str) -> TsharkError:
    if returncode < 0:  # killed by a signal: a bug in tshark, not in the capture
        return TsharkCrashError(tr(
            "tshark se cerró de forma inesperada (señal %d) al leer esta captura. Suele ser un "
            "fallo de esa versión de Wireshark: actualízala y vuelve a probar.",
            "tshark crashed (signal %d) while reading this capture. It is usually a bug in that "
            "Wireshark version: update it and try again.") % -returncode, -returncode)
    return TsharkError(tr("tshark terminó con código %d: %s", "tshark exited with code %d: %s") % (
        returncode, clean_stderr(stderr, pcap_path)))


def find_tshark() -> Optional[str]:
    env_path = os.environ.get(config.TSHARK_PATH_ENV)
    if env_path:
        return env_path if os.path.isfile(env_path) else None
    found = shutil.which("tshark")
    if found:
        return found
    for candidate in _TSHARK_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return None


def install_instructions() -> str:
    if sys.platform == "darwin":
        return tr(
            "tshark no está instalado. En macOS: 'brew install wireshark' "
            "(solo CLI) o 'brew install --cask wireshark' (app completa). "
            "También puedes definir TSHARK_PATH apuntando al binario.",
            "tshark is not installed. On macOS: 'brew install wireshark' "
            "(CLI only) or 'brew install --cask wireshark' (full app). "
            "You can also set TSHARK_PATH to the binary.",
        )
    if sys.platform.startswith("linux"):
        return tr(
            "tshark no está instalado. Debian/Ubuntu: 'sudo apt install tshark'. "
            "Fedora: 'sudo dnf install wireshark-cli'. "
            "También puedes definir TSHARK_PATH apuntando al binario.",
            "tshark is not installed. Debian/Ubuntu: 'sudo apt install tshark'. "
            "Fedora: 'sudo dnf install wireshark-cli'. "
            "You can also set TSHARK_PATH to the binary.",
        )
    return tr(
        "tshark no está instalado. Descarga Wireshark desde "
        "https://www.wireshark.org/download.html (incluye tshark) o define "
        "TSHARK_PATH apuntando al binario.",
        "tshark is not installed. Download Wireshark from "
        "https://www.wireshark.org/download.html (includes tshark) or set "
        "TSHARK_PATH to the binary.",
    )


def tshark_version(tshark_path: str) -> str:
    try:
        out = subprocess.run(
            [tshark_path, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        ).stdout
        return out.splitlines()[0].strip() if out else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def field(layers: dict, name: str, default: Optional[str] = None) -> Optional[str]:
    """First value of a tshark field from an ek 'layers' object."""
    value = layers.get(name.replace(".", "_"))
    if value is None:
        return default
    if isinstance(value, list):
        return str(value[0]) if value else default
    return str(value)


def field_bool(layers: dict, name: str) -> bool:
    return field(layers, name) in ("True", "true", "1")


def field_present(layers: dict, name: str) -> bool:
    return name.replace(".", "_") in layers


def iter_packets(
    tshark_path: str,
    pcap_path: str,
    timeout_s: Optional[int] = None,
    display_filter: Optional[str] = None,
    fields: Optional[List[str]] = None,
    decode_as: Optional[List[str]] = None,
    on_cut_short: Optional[Callable[[], None]] = None,
    on_oversized: Optional[Callable[[], None]] = None,
    only_protocols: Optional[List[str]] = None,
) -> Iterator[dict]:
    """Stream per-packet field dicts from a single tshark pass.

    ``display_filter`` limits the output to matching packets (tshark still
    dissects every packet in order, so TCP analysis stays correct). Closing the
    generator early kills tshark. A file cut in the middle of a packet yields
    every packet before the cut and then calls ``on_cut_short``. A packet whose
    line exceeds MAX_EK_LINE_BYTES is dropped and calls ``on_oversized``.
    ``only_protocols`` leaves every other dissector off.
    """
    timeout_s = timeout_s or config.TSHARK_TIMEOUT_S
    cmd = [tshark_path, "-r", pcap_path, "-n", "-T", "ek"]
    cmd += decode_as_args(decode_as)
    if only_protocols:
        cmd += ["--only-protocols", ",".join(only_protocols)]
    if display_filter:
        cmd += ["-Y", display_filter]
    for name in (fields or FIELDS):
        cmd += ["-e", name]

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + timeout_s
    stderr_parts: List[bytes] = []
    stdout_buffer = b""
    dropping = False  # inside a line over MAX_EK_LINE_BYTES, until its newline
    selector = selectors.DefaultSelector()
    try:
        assert proc.stdout is not None
        assert proc.stderr is not None
        selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
        selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TsharkTimeoutError(
                    tr("tshark excedió el tiempo máximo de análisis (%ds)", "tshark exceeded the maximum analysis time (%ds)") % timeout_s
                )
            for key, _ in selector.select(timeout=min(remaining, 0.25)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if key.data == "stderr":
                    # Keep a useful error message without allowing malformed input
                    # to consume unbounded memory.
                    if sum(map(len, stderr_parts)) < 8192:
                        stderr_parts.append(chunk)
                    continue
                stdout_buffer += chunk
                if len(stdout_buffer) > MAX_EK_LINE_BYTES and b"\n" not in stdout_buffer:
                    # One monstrous packet must not cost the user the analysis;
                    # its line is thrown away without ever being held whole.
                    dropping = True
                    stdout_buffer = b""
                while b"\n" in stdout_buffer:
                    raw_line, stdout_buffer = stdout_buffer.split(b"\n", 1)
                    if dropping or len(raw_line) > MAX_EK_LINE_BYTES:
                        dropping = False
                        if on_oversized is not None:
                            on_oversized()
                        continue
                    line = raw_line.decode("utf-8", errors="replace")
                    if '"layers"' not in line:
                        continue
                    try:
                        doc = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    layers = doc.get("layers")
                    if isinstance(layers, dict):
                        yield layers
        returncode = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        if returncode != 0:
            stderr = b"".join(stderr_parts).decode("utf-8", errors="replace")
            if not is_cut_short(stderr):
                raise _exit_error(returncode, stderr, pcap_path)
            if on_cut_short is not None:
                on_cut_short()
    finally:
        selector.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
