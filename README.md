# PcapAnalyzer

*Versión en español: [README.es.md](README.es.md).*

Find the network fault in seconds, not hours. Upload a `.pcap` / `.pcapng` capture
(gzip or zstd too) and PcapAnalyzer tells you what is failing, why, and what to check next.
It runs on your own machine, so captures never leave your network.

**Free and open source (Apache 2.0). Status: beta.**

- Try it without installing anything: <https://pcap-analyzer-seven.vercel.app/#demo>
- Download: <https://sebaandrada6.gumroad.com/l/hspgx> (free), the same package from [GitHub Releases](https://github.com/sebaandrada-cell/PcapAnalyzer/releases/latest), or clone this repository.

## What it does

- **51 detectors** that run on every capture, each with a severity and a next step:
  - TCP: firewall blocks (SYN→RST), retransmissions, duplicate ACKs, loss and
    reordering, zero and full windows, resets after the handshake, slow handshakes.
  - Path: PMTUD black holes, low MSS, IP fragmentation, ICMP errors, routing loops,
    IPsec packets fragmented after encryption or too big for the path, the tunnel MTU
    inferred from the capture, TCP inside a tunnel with an unclamped MSS, and tunnel
    packets with DF that do not fit the path.
  - Name and address services: unanswered or slow DNS, SERVFAIL, NXDOMAIN bursts,
    DHCP NAK / DECLINE / no answer, duplicate IPs, ARP storms.
  - Applications: HTTP 4xx / 5xx and slow responses, TLS alerts, SSL 3.0 / TLS 1.0 / 1.1.
  - Network access (RADIUS / 802.1X): Access-Reject, servers that never answer or answer
    late, CoA / Disconnect NAK, EAP method mismatch, EAP-Failure, devices without a
    supplicant and EAPOL-Start nobody answers. User names are counted, never shown.
  - Windows logons (Kerberos, SMB2, LDAP): wrong password, unknown user, locked,
    disabled or expired accounts, clock skew, unsupported encryption types, missing
    SPNs and LDAP signing required, read from the server's own error code.
  - Network stability: spanning-tree topology changes, HSRP / VRRP failovers, OSPF
    adjacencies being rebuilt or flapping, and routing loops.
  - Voice (SIP / RTP): failed or unanswered calls, one-way audio, and RTP streams with
    loss or jitter.
  - Wi-Fi (monitor-mode captures): many retries, a weak signal or a very low data rate
    per station, 4-way handshakes that fail (a wrong passphrase), slow roaming,
    channels the access points report as busy, and disconnections, rejected
    connections and deauthentication floods.
  - Tunnels: IPsec (IKE and ESP), WireGuard, OpenVPN, GRE, L2TP and Teredo that are
    one-way, never answer a handshake or keep renegotiating.
  - Security: port scans and sweeps, cleartext logins (FTP, POP3, IMAP, SMTP AUTH,
    HTTP Basic; credentials are never stored or shown), Telnet / SMBv1 / SNMP v1-v2c,
    ARP spoofing, overlapping IP fragments, Windows executables downloaded over HTTP
    under another name or type (an `MZ` file served as a PDF or an image).
- **Capture quality first.** It warns when the capture itself limits the result:
  frames duplicated by a mirror port, traffic seen in one direction only, truncated
  packets, connections already open when the capture started.
- **Wireshark-style views:** packet list with real Wireshark display filters over the
  whole capture, colouring, CSV export, expert info, HTTP / DNS / DHCP / TLS tables,
  response times and a flow diagram per conversation.
- **AI investigation (optional):** an AI investigates the capture with tools (real
  filters, stream detail, statistics) and cites the packets behind every claim. You
  can then ask follow-up questions. It uses your own Anthropic API key; without one, a
  demo mode runs the full flow with text generated from the analysis, at no cost.
- **Network or server?** Each server's response time split into network round trip
  and server time, and a TCP graph per conversation (throughput, bytes in flight,
  receiver window) that shows what limits a transfer.
- **Where the capture was taken:** switch and port from LLDP / CDP, gateway and DHCP.
- **Decode As** for services on non-standard ports, and **HTTPS decryption** on your
  machine with an `SSLKEYLOGFILE` sent with the upload.
- **Compare with a reference capture** (before/after, or a working site against a failing one): new, worse, better and resolved findings by type, key metrics and protocol changes. Computed in the browser; nothing is stored.
- **PDF report**, Spanish and English interface, light and dark theme.

## Quick start

You need **Docker** with Docker Compose. On Windows, run the script from Git Bash or WSL.

```bash
git clone https://github.com/sebaandrada-cell/PcapAnalyzer.git
cd PcapAnalyzer
./start.sh
```

The script creates a random access token (shown once, stored in `.env`) and starts the
app. When the build finishes, open <http://localhost:8080>, paste the token into the
"API token" field (top right) and upload a capture, or click "Try the sample capture".

The app listens on `127.0.0.1` only. Do not expose it on a network without an
authenticated reverse proxy: the API can use your AI account.
[QUICKSTART.md](QUICKSTART.md) has the details, the AI setup and troubleshooting.

### Without Docker

You need Python 3.9+, Node 20+ and **tshark** (installed with Wireshark).

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
export API_TOKENS="$(openssl rand -hex 32)"
.venv/bin/uvicorn app.main:app --reload
```

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:5173> and paste the same token. If tshark is not on your `PATH`,
set `TSHARK_PATH` to the binary.

### From your AI assistant (MCP)

`python -m app.mcp_server` runs PcapAnalyzer as a local MCP server, so Claude Desktop,
Claude Code or any MCP client can run the detectors on a capture that stays on your
disk. Packet contents stay hidden unless you start it with `--allow-content`. Needs
Python 3.10+; setup in [docs/mcp.md](docs/mcp.md) (Spanish).

## Privacy

- The capture is analysed on your machine. While an AI investigation lasts it is kept
  encrypted (60 minutes of inactivity, or until you press "Delete capture now") and is
  then deleted.
- The AI is optional and uses your own Anthropic API key. It only sees what its tools
  return, never the pcap file. With "allow packet content" off (the default) that is
  packet metadata: IPs, MACs, ports, DNS names, TLS SNI and HTTP host and path. URL
  query strings, the login commands of FTP, POP3, IMAP, SMTP and Telnet, packet
  comments and the process information Wireshark 5.0 can record (user name, program
  path, command line) are hidden.
  Nothing is anonymised: IP addresses and hostnames are sent as they are.
- No telemetry and no accounts for the self-hosted version.
- If the capture belongs to a customer, you decide what reaches Anthropic and you are
  responsible for that data. Anthropic processes API data under its
  [Commercial Terms](https://www.anthropic.com/legal/commercial-terms) and Data Processing
  Addendum; by default it does not train on it and deletes it within 30 days
  ([details](https://platform.claude.com/docs/en/build-with-claude/api-and-data-retention)).
  The author of PcapAnalyzer receives nothing. Without a key, or in demo mode, nothing
  leaves your machine.
- Only analyse captures you are allowed to make and to process.

## Tests

```bash
cd backend && .venv/bin/python -m pytest -q    # needs tshark
cd frontend && npm test
```

## Feedback

PcapAnalyzer is a beta. It has been tested with synthetic fixtures and public sample
captures, and the most useful feedback is a capture where it misses a problem or
reports one that is not real. Please open an issue at
<https://github.com/sebaandrada-cell/PcapAnalyzer/issues> and describe the case.
**Do not attach captures that contain real credentials or customer data**; anonymise
them first or describe the pattern.

The technical reference (JSON schema, detector thresholds, limits, API errors) is in
[README.es.md](README.es.md), in Spanish.

## Disclaimer

The diagnosis is automatic and meant as a starting point: check it before you act on it
or pass it on. PcapAnalyzer is provided "as is", without warranties of any kind (see
sections 7 and 8 of the license).

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for third-party software: tshark /
Wireshark (GPL) runs as a separate program and is not distributed with PcapAnalyzer.

Wireshark and the "fin" logo are registered trademarks of the Wireshark Foundation.
Anthropic and Claude are trademarks of Anthropic, PBC. PcapAnalyzer is an independent
project, not affiliated with or endorsed by either of them.
