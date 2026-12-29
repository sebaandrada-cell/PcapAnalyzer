# PcapAnalyzer

*Versión en español: [README.es.md](README.es.md).*

Find the network fault in seconds, not hours. Upload a `.pcap` / `.pcapng` capture
(gzip or zstd too) and PcapAnalyzer tells you what is failing, why, and what to check next.
It runs on your own machine, so captures never leave your network.

**Free and open source (Apache 2.0). Status: beta.**

- Try it without installing anything: <https://pcap-analyzer-seven.vercel.app/#demo>
- Download: [latest release on GitHub](https://github.com/sebaandrada-cell/PcapAnalyzer/releases/latest), or clone this repository. The same package is on [Gumroad](https://sebaandrada6.gumroad.com/l/hspgx) (free), but Chrome may flag that download.

![Detected problems in the sample capture: a SYN answered by an immediate RST, with what to check and who usually fixes it](https://raw.githubusercontent.com/sebaandrada-cell/PcapAnalyzer/main/marketing/06-detected-problems-en.jpg)

## What it does

- **71 detectors** that run on every capture, each with a severity and a next step:
  - TCP: firewall blocks (SYN→RST), retransmissions, duplicate ACKs, loss and
    reordering, zero and full windows, resets after the handshake, slow handshakes.
  - Time lost between packets: connections cut while idle by a firewall or NAT, 200 ms
    delayed-ACK pauses, periodic outages, missing window scaling or SACK, and servers that are slow
    to answer, measured without decrypting anything.
  - Path: PMTUD black holes, low MSS, IP fragmentation, ICMP errors, routing loops,
    IPsec packets fragmented after encryption or too big for the path, the tunnel MTU
    inferred from the capture, TCP inside a tunnel with an unclamped MSS, and tunnel
    packets with DF that do not fit the path.
  - Name and address services: unanswered or slow DNS, SERVFAIL, NXDOMAIN bursts,
    DHCP NAK / DECLINE / no answer, duplicate IPs, ARP storms.
  - Applications: HTTP 4xx / 5xx and slow responses, TLS alerts, SSL 3.0 / TLS 1.0 / 1.1.
  - Services through the firewall: QUIC (HTTP/3) blocked, asymmetric routes, explicit
    proxies (407, refused CONNECT, PAC/WPAD not found), captive portals (FortiGate and
    Palo Alto login pages included), NTP that does not answer or a skewed clock, IPv6
    that fails before IPv4 is tried, and Microsoft 365 / Teams / Zoom with media ports
    blocked, SSL inspection or a proxy in the way.
  - Requests nobody answers and refusals explained: lost or unanswered pings, silent SNMP
    agents, DHCPv6 with no server, BGP sessions that go down (with the router's own reason),
    mail a server refuses and database logins or errors, read from their codes only.
  - Broadcast storms (telling a loop from a noisy host) and packets lost in microbursts.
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
- **A report in tabs:** a summary with the most likely cause and the first three things to look at, then
  problems, AI investigation, traffic, packets and tools. The browser's Back button returns to where you were.
- **Three optional questions** before you upload: who has the problem, when it failed and where you captured.
  With the time, the report says whether the capture covers that moment and shows its packets. The answers stay
  in your browser and never reach the AI.
- **Where the time of each connection went:** DNS lookup, connect, TLS, waiting for the server and receiving,
  one bar per TCP connection, slowest first. It works on encrypted traffic because it only uses packet times.
- **What failed at the same time:** a map of finding types against time. Click a square to open its packets.
- **Capture quality first.** It warns when the capture itself limits the result:
  frames duplicated by a mirror port, traffic seen in one direction only, truncated
  packets, connections already open when the capture started.
- **What to do now:** each finding comes with a test to run, the result that confirms it, the one
  that rules it out and what to capture if neither settles it. Findings of the same type share one guide.
- **What you can rule out:** the usual suspects this capture clears, and the ones it cannot tell.
- **Wireshark-style views:** packet list with real Wireshark display filters over the
  whole capture, colouring, CSV export, expert info, HTTP / DNS / DHCP / TLS tables,
  response times, a flow diagram per conversation and a traffic chart that zooms to the
  millisecond and opens the packets behind any point.
- **AI investigation (optional):** an AI investigates the capture with tools (real
  filters, stream detail, statistics) and cites the packets behind every claim. The application then runs
  every packet and filter it cites and marks the ones that do not hold. You
  can then ask follow-up questions. It uses your own Anthropic API key; without one, a
  demo mode runs the full flow with text generated from the analysis, at no cost.
- **Network or server?** Each server's response time split into network round trip
  and server time, and a TCP graph per conversation (throughput, bytes in flight,
  receiver window) that shows what limits a transfer.
- **Where the capture was taken:** switch and port from LLDP / CDP, gateway and DHCP.
- **Decode As** for services on non-standard ports, and **HTTPS decryption** on your
  machine with an `SSLKEYLOGFILE` sent with the upload.
- **Firewall output explained:** paste FortiGate `diagnose debug flow`, Palo Alto `show counter global` / `test security-policy-match` or Cisco ASA/FTD `packet-tracer` / `show asp drop` and get the verdict (dropped or allowed), the rule or check behind it and what to change. It also gives the commands to collect that output for a given IP and port. Read in the browser; the text is not sent anywhere.
- **Sniffer, sessions and the user's computer:** paste FortiGate `diagnose sniffer packet … 6` hex output and it becomes a .pcap to analyse or download (no file transfer from the firewall needed); Palo Alto `show session id` (rule, zones, NAT, nothing coming back); and `ipconfig /all`, `route print`, `netsh wlan show interfaces`, `ip a` / `ip r`, `traceroute` / `tracert`, `nslookup` and `dig` (no DHCP, two gateways, public DNS on a domain PC, weak Wi-Fi, where a traceroute stops or slows down, DNS errors). English and Spanish Windows output.
- **Commands per vendor for each finding:** FortiGate, Palo Alto, Cisco ASA / IOS, Aruba CX, Windows and Linux, in three blocks (check, apply, undo), with the IP, port, MSS or MAC taken from the capture once validated. Templates to review, never applied by the app.
- **Firewall logs matched against the capture:** load a FortiGate (key=value) or Palo Alto (syslog CSV or exported CSV) log and get implicit and rule denies, resets, sessions nobody answered, security blocks and VPN failures, grouped by destination; with a capture loaded, the conversations that appear in the log (through NAT too) and whether the log covers the capture period. Read in the browser.
- **Two capture points:** upload a second capture of the same problem taken elsewhere (the other side of the firewall, the server). Packets are paired, through NAT too, to show which ones pass one point and never reach the other, the one-way delay of the stretch between them (clock offset worked out), conversations seen at one point only, and what the path rewrites (NAT, MSS, window scaling, DSCP, sequence numbers). A packet that crashes tshark is still paired by its headers, so it does not look lost. Installed version only.
- **Firewall configuration review:** load a FortiGate (`show full-configuration` or `.conf` backup) or Palo Alto (running-config XML) configuration; it is read in the browser with secrets masked. Flags any-any, unlogged and shadowed rules, admin access on the internet side or over HTTP/Telnet, unrestricted admins, unused objects, long session TTL and `asymroute`; with a capture, ties it to the findings (MSS clamping, SIP ALG, which rule takes each blocked SYN), and compares both ends of an IPsec VPN (IKE version, proposals, DH, PFS, selectors), FortiGate and Palo Alto mixed.
- **Configuration generator:** fill a form, or describe the change in your own words, and get the FortiGate or Palo Alto commands to publish a service (VIP or NAT plus rule), a site-to-site IPsec VPN, a rule between zones, MSS clamping, a DHCP relay or a VLAN, each with its undo. With a configuration loaded it suggests its interface and zone names and warns about names it does not have. The output is checked against a list of known commands; pre-shared keys are never written (`<pre-shared-key>`). The AI, when there is one, only fills the form; without it a keyword reader does. Nothing is applied.
- **Start from the symptom and text for the ticket:** before uploading, pick what the user complains about (slow, cannot connect, VPN drops, VoIP without audio, unstable Wi-Fi) to get where to capture and what to look for, and to order the findings by what explains that symptom. After the analysis, a summary ready to paste into the ticket (symptom, probable cause, evidence, next step) or to send to the ISP or vendor TAC (capture window in UTC, capture point, affected flows with retransmissions, RTT and MSS, what you ask them to check), in Markdown or plain text, with internal IPs hidden for the provider by default. Built in the browser.
- **Anonymised copy to send out:** "Export → Download anonymised copy" gives a `.pcapng` for a vendor or support. IPs, MACs and names are replaced with made-up ones, consistently within the file, and contents are left out: every packet starts empty and only what the app recognises is written back. Packets keep their number, time, original size and flags. Times, sizes, ports, protocols and who talks to whom stay visible, so it reduces the risk, it does not remove it: review it before sending. Findings that depend on contents (cleartext credentials, certificates, Windows sign-in errors...) are lost in the copy. Also `python -m app.cli anonymize capture.pcapng -o clean.pcapng`. Installed version only.
- **What the AI knows about each broken conversation:** for up to 12 TCP conversations behind the findings, the AI gets how the handshake ended, which side resent data, the slowest answer, the longest silence and who closed, with packet numbers. Taken from TCP headers, never from the content.
- **Command line for scripts and RMM:** `python -m app.cli analyze capture.pcapng` prints a summary, `--markdown` the text for a ticket and `--json` the findings for a script. The exit code is 0 ok, 1 warning, 2 critical, 3 error, so a monitoring check can alert on it.
- **Cases, client baselines and one timeline:** save analyses, pasted outputs and notes of a ticket in a case, or a capture from when things worked as a client's baseline to compare new captures against; everything stays in the browser (IndexedDB), with JSON export and import to move a case. A timeline puts the capture findings and the firewall log lines on one axis (with the firewall's time zone for Palo Alto lines).
- **Verdict, map and presentation mode:** a sentence at the top with the most likely cause, a confidence level (lowered by a poor capture, a symptom that does not fit or several unrelated problems) and a button to its evidence; a map of the captured host, switch port, gateway and main peers with the worst finding on each link; findings marked on the traffic chart; and a presentation mode that hides the technical parts for a meeting. The dashboard fits a phone screen.
- **Compare with a reference capture** (before/after, or a working site against a failing one): new, worse, better and resolved findings by type, key metrics and protocol changes. Computed in the browser; nothing is stored.
- **Findings anyone can check:** each one carries the Wireshark filter that shows it, how many frames it matches and which are the first and last (counted by `tshark`), and the command that lists them. With the SHA-256 of the capture, it is all in the PDF report, the ticket text, the command line and the web.
- **PDF report**, Spanish and English interface, light and dark theme.
- **Minimalist style**, optional: the same report without boxes, with the secondary sections folded into one line and one line per finding. Nothing is removed.

## Quick start

You need **Docker**, installed and open (Docker Desktop on Mac and Windows; it needs a
paid subscription in companies with 250+ employees or $10M+ in revenue).

```bash
git clone https://github.com/sebaandrada-cell/PcapAnalyzer.git
cd PcapAnalyzer
```

**Mac and Linux**

```bash
./start.sh
```

**Windows:** double-click `start.cmd`, or run it from a terminal:

```bat
.\start.cmd
```

The first time takes a few minutes. When the app is ready your browser opens at
<http://localhost:8080>, already signed in: upload a capture, or click "Try the sample
capture". The random access token stays in `.env`; the browser gets it through a link that
works once.

The app listens on `127.0.0.1` only. Do not expose it on a network without an
authenticated reverse proxy: the API can use your AI account.
[QUICKSTART.md](QUICKSTART.md) has the step-by-step for each system, the AI setup and troubleshooting.

### Without Docker (Mac and Linux)

You need **tshark** (installed with Wireshark), [uv](https://docs.astral.sh/uv/) and,
the first time only, Node 20+ to build the web app.

```bash
./start-local.sh
```

It builds the web app, creates `.venv-local` with Python 3.12, generates the same
access token as `./start.sh` and serves everything on <http://localhost:8080>
(`127.0.0.1` only). On macOS it also finds tshark inside `Wireshark.app`.

For development (hot reload), run the backend and Vite separately:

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

## Costs and API key

PcapAnalyzer is free. The AI part is not: each model call is paid with the Anthropic
API key of whoever runs the app, and the author receives nothing.

PcapAnalyzer ships with **no API key**: the release script refuses to package one, and
the public web demo has no backend, so it never calls the model. Using PcapAnalyzer
never spends the author's tokens or API credits; each installation pays only for its
own use, with its own key.

- **Set up the key.** Create one in the [Claude Console](https://platform.claude.com/)
  and put it in `.env` (with `./start.sh`) or `backend/.env` (without Docker):
  `ANTHROPIC_API_KEY=sk-ant-...` and `LLM_DEMO=0`. Then restart the app.
- **Set a spend limit** for your organization in the Claude Console, so a long
  investigation or a mistake can never cost more than you are willing to pay.
- **Try it for free first.** `LLM_DEMO=1` gives simulated AI answers with no key and
  no cost (`./start.sh` turns it on when there is no key).
- **Prompt caching.** Every call repeats the tool definitions, the system prompt and
  the conversation so far. The app marks them for Anthropic's prompt cache, so on the
  next call those tokens are read from the cache at a fraction of the input price
  (0.05x on Claude Opus 5.5). Writing to the cache costs a bit more than normal input
  (1.25x for 5 minutes, 2x for 1 hour).
  - `CACHE_TTL_PREFIX` (`5m` or `1h`, default `1h`): how long the tools and system
    prompt stay cached. One hour survives the pauses while you read the results.
  - `CACHE_TTL_MESSAGES` (`5m` or `1h`, default `5m`): the same for the conversation
    history. It can't be longer than `CACHE_TTL_PREFIX`; the app refuses to start if
    it is.
- **Rough cost.** With Claude Opus 5.5, a follow-up question costs roughly
  **€0.10–0.50** and the initial investigation up to about **€1**. This is an
  estimate from the price table and a typical turn (cached tools and system prompt, a
  few tool calls), not a measurement, converted from dollars at about €0.9 per $1. It
  depends a lot on the size of the capture and on how many tools the AI runs. The
  investigation panel shows the estimated cost of each session from the tokens
  actually used.
- **Cheaper model.** `LLM_MODEL` selects another model, for example
  `LLM_MODEL=claude-sonnet-5-5`.
- **Usage log (optional).** `LOG_USAGE=1` writes one JSON line per model call to the
  backend log, with token counts only. It never records questions, answers, tool
  results or anything from the capture, and the log stays on your machine.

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
- While you have the app open, it asks GitHub at most once a day whether there is a new
  version, and tells you if so. The request carries nothing about you, your captures or
  the version you run; GitHub sees your IP address, as with any visit. It never downloads
  or installs anything. `UPDATE_CHECK=0` in `.env` turns it off.
- If the capture belongs to a customer, you decide what reaches Anthropic and you are
  responsible for that data. Anthropic processes API data under its
  [Commercial Terms](https://www.anthropic.com/legal/commercial-terms) and Data Processing
  Addendum; by default it does not train on it and deletes it within 30 days
  ([details](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention)).
  The author of PcapAnalyzer receives nothing. Without a key, or in demo mode, nothing
  from your captures leaves your machine.
- Only analyse captures you are allowed to make and to process.

## Tests

```bash
cd backend && .venv/bin/python -m pytest -q    # needs tshark
cd frontend && npm test
```

## Feedback

PcapAnalyzer is a beta. It has been tested with synthetic fixtures and public sample
captures, and the most useful feedback is a capture where it misses a problem or
reports one that is not real. Please
[report it with this form](https://github.com/sebaandrada-cell/PcapAnalyzer/issues/new?template=detection.yml),
in English or Spanish.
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
Anthropic and Claude are trademarks of Anthropic, PBC. FortiGate, Palo Alto, Cisco and the
other product names are trademarks of their owners, mentioned only to indicate
compatibility. PcapAnalyzer is an independent project, not affiliated with or endorsed by
any of them.
