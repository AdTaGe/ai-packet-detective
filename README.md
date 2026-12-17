# AI Packet Detective

**Live network traffic analyzer + rule-based IDS with a Gemini-powered SOC analyst, in a single-screen NOC cockpit.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-WebSockets-009688?logo=fastapi&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-Npcap-2C3E50)
![Gemini](https://img.shields.io/badge/Google%20Gemini-2.5%20Pro%20%2F%20Flash-8E75B2?logo=googlegemini&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-F59E0B)

AI Packet Detective captures packets from your Wi-Fi or Ethernet adapter in real time, decodes the common protocols (TCP, UDP, DNS, HTTP, HTTPS/QUIC, ICMP, ARP), runs every packet through a small intrusion-detection rule engine and streams everything to a dark, SOC-style browser dashboard over WebSockets. A built-in AI analyst (Google Gemini) can explain any packet or alert, or answer free-form questions about your traffic.

> The dashboard UI is in Turkish; code comments are written in Turkish as a teaching aid for networking and security students.

![Dashboard: live packet feed, simulated SYN scan and the SOC Expert AI analysis](docs/dashboard.png)

![Analytics: protocol distribution, protocol counts and top talkers](docs/analytics.png)

<sub>Screenshots use synthetic traffic only: RFC 5737 documentation IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), RFC 2606 example domains and a canned AI response. No real network data is shown.</sub>

## Features

- **Live capture & offline PCAP forensics:** Scapy sniffer in a background thread with instant, non-blocking stop/start; virtual Windows sub-drivers (WFP, QoS, WAN Miniport, Teredo, Bluetooth, etc.) are filtered from the adapter list. You can also upload `.pcap` / `.pcapng` captures (up to 50 MB) for offline analysis through the exact same parser and IDS pipeline, and export the active session back to `.pcap`.
- **Protocol decoding, TLS SNI & JA3:** source/destination IP:port, TCP flags (SYN, SYN-ACK, ACK, PSH, FIN, RST), DNS queries, HTTP request lines, ICMP types, a safe 200-character plaintext payload preview, passive **TLS ClientHello SNI** extraction, and **JA3** client fingerprinting (GREASE values stripped, searchable in the query bar, classified per session as `blocklisted` / `rare` / `common`). Discovered hostnames are cached per IP in a bounded LRU map (2,048 entries) and shown alongside subsequent packets to/from that host, and are searchable via the query bar.
- **HTTP/1.x file carving & SHA-256:** reassembles plaintext HTTP/1.x server responses by TCP sequence number (`Content-Length`, `Transfer-Encoding: chunked`, or EOF on FIN/RST, keep-alive, bounded gzip/deflate decompression), detects MIME by magic bytes, hashes with SHA-256, and lists carved files live in the **Çıkarılan Dosyalar** tab.
- **Zeek-style connection summary:** the **Bağlantı Özeti** tab aggregates the entire session (TCP, UDP, ICMP, ARP and other protocols, up to 20,000 flows) with per-direction packet/byte counters, simplified Zeek `conn_state` codes, high-outbound highlighting, sorting, search, and click-to-filter into the packet table.
- **External custom IDS rules (`rules.yaml`):** configure port, CIDR, plaintext substring, regex rules and a `ja3_blocklist` in YAML with strict validation (`yaml.safe_load`) and thread-safe hot reload from the IDS tab (`POST /api/rules/reload`).
- **Packet inspector & Follow Stream:** click any packet row (or press Enter) to open a right-side inspector drawer with collapsible OSI layer breakdowns (Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP, DNS, TLS SNI, Payload) and a Wireshark-style Hex + ASCII dump (up to 4,096 bytes), while keeping the one-click AI explain action. For TCP and UDP packets, **Konuşmayı Takip Et (Follow Stream)** reconstructs the bidirectional conversation (client amber, server cyan, skipping exact TCP retransmissions, capped at 256 KB) from packets still present in the 500-packet ring buffer.
- **Live traffic timeline:** the **Protokol Dağılımı & Grafikler** tab includes a **Trafik Zaman Çizelgesi** line chart plotting session-wide packets/sec (amber) with an optional bytes/sec (cyan) overlay on a second axis, auto-aggregating spans longer than 600 s into wider per-second buckets.
- **On-demand reverse DNS (PTR):** `GET /api/rdns/{ip}` (and the optional **Sorgula** button inside the IP threat-intel drawer) performs a manual reverse-DNS lookup via your system resolver (`socket.gethostbyaddr`, 2 s timeout, 1 h cache, global IPs only — never runs automatically per packet).
- **Rule-based IDS** with per-rule cooldowns and capture-time sliding windows (so offline PCAPs are judged by their recorded timestamps):
  | Rule | Trigger | Severity |
  |---|---|---|
  | Cleartext credentials | `password`, `user`, `login`, `token`, `auth` in HTTP (port 80) payloads | High |
  | SYN port scan | One source hits more than 15 distinct ports with SYN within 5 s | Critical |
  | ARP spoofing | The same IP is announced from different MAC addresses | Critical |
  | Risky ports (`rules.yaml`) | Telnet (23), FTP (21), common reverse-shell/IRC ports (4444, 1337, 6667) — shipped in `rules.yaml` | Medium |
  | JA3 blocklist (`rules.yaml`) | TLS ClientHello JA3 MD5 hash listed under `ja3_blocklist` | High |
  | ICMP sweep / flood | One source sends ICMP echo requests to > 10 distinct hosts in 10 s (sweep) or > 50 echo requests to one host in 5 s (flood); echo replies ignored | High |
  | DNS tunneling indicator | DNS query with any label > 40 chars, full qname > 100 chars, or longest label (>= 20 chars) Shannon entropy > 4.0 bits/char (reverse `.in-addr.arpa` / `.ip6.arpa` lookups skipped) | Medium |
- **IP threat intel & GeoIP drawer:** click any external IP in the traffic feed or IDS alerts to inspect country/flag, city/region, ISP, ASN/org and optional AbuseIPDB reputation score in a right-side drawer (results cached in memory for 1 hour). Private, loopback, link-local, multicast, reserved and documentation IPs never leave your machine. GeoIP lookups send the clicked IP to `ip-api.com` over plain HTTP and only happen on click.
- **Session report export:** download the current session (source, packet counts, protocol breakdown, top 10 talkers, all IDS alerts and the latest AI analysis) as JSON, CSV or Markdown from the top bar.
- **AI SOC analyst (Gemini or local Ollama):**
  - *SOC Expert* mode: at most four terse bullets (communication summary, dominant activity, anomaly and risk verdict, optional action).
  - *Education* mode: detailed, teaching-oriented explanations of ports, flags and protocols.
  - One-click "explain this packet / alert", quick prompts and free-form chat grounded in a statistical summary of the last 500 packets.
  - Switch between **Gemini** (cloud: `gemini-2.5-pro` → `gemini-2.5-flash` with retry/fallback) and **Ollama** (local LLM, no data leaves your machine) directly from the AI panel header.
- **Resilient AI calls:** `gemini-2.5-pro` first, automatic fallback to `gemini-2.5-flash` on 503/429 (then `gemini-3.5-flash-lite` and `gemini-3.1-flash-lite` as a last-resort safety net for keys without 2.5 access), exponential backoff (3 attempts per model), 30 s request timeout, and a clean "service busy" message instead of raw API errors. The send button is locked while a request is in flight.
- **NOC cockpit UI:** a single 100vh screen with KPI cards, tabbed views (live feed, IDS alerts with unread badge, traffic timeline + protocol charts + top talkers, and read-only session history), protocol chips + structured packet query bar, auto-scroll, and a right-side packet inspector / Follow Stream drawer. Built with vanilla JS, Tailwind (CDN) and Chart.js, with no build step.
- **Structured packet query bar:** filter live WebSocket packets, loaded PCAP sessions, or the server buffer (`GET /api/packets`) with `proto:`, `ip:` (including CIDR), `port:`, `alert:` and free-text terms combined with AND logic.
- **SQLite session history:** automatically persists session summaries (source, counts, protocol breakdown, top talkers, up to 200 alerts and the latest AI summary) to local `data/history.db` on live capture stop (>0 packets) and PCAP upload, plus manual save and a read-only **Geçmiş** tab.
- **Optional webhook alerting:** forward High and Critical live IDS alerts to Discord, Slack or any generic JSON webhook with built-in rate limiting and non-blocking delivery.
- **Safe by default:** the API and WebSocket reject foreign `Host`/`Origin` headers, so other websites open in your browser cannot read your packets (CSRF / DNS rebinding protection); HTML-escaped rendering of packet data and AI Markdown (XSS-safe), bounded ring buffers (500 packets, 200 alerts) and the server binds to `127.0.0.1`.

## Architecture

```mermaid
flowchart LR
    NIC[Network adapter<br/>Npcap] --> S[sniffer.py<br/>Scapy thread]
    S --> P[Parser<br/>JSON packet]
    P --> D[anomaly_detector.py<br/>IDS rules]
    P --> B[(Ring buffer<br/>last 500 packets)]
    D --> B
    S -- call_soon_threadsafe --> Q[asyncio queue]
    Q --> WS[FastAPI WebSocket<br/>/ws/packets]
    WS --> UI[Browser cockpit<br/>static/]
    UI -- REST --> API[FastAPI main.py]
    API --> AI[ai_analyzer.py<br/>google-genai]
    B --> AI
    AI --> G[Gemini 2.5 Pro / Flash]
```

| Path | Role |
|---|---|
| `backend/main.py` | FastAPI app: REST endpoints, packet inspection/stream/timeline/rDNS APIs, carved files download, connection flows, custom rules reload, packet filtering, session history API, report export, WebSocket broadcaster, webhook hook |
| `backend/sniffer.py` | Interface discovery, Scapy capture thread, shared live/offline packet parser (SNI, JA3, LRU hostname map, per-second timeline buckets, `has_alert`/`alert_ids`), wiring for IDS, custom rules, file carver and flow table |
| `backend/parser.py` | Pure stateless packet parser: hand-written TLS ClientHello SNI extractor, OSI layer dissector (with JA3), Hex + ASCII dumper, TCP/UDP Follow Stream reconstructor |
| `backend/carver.py` | HTTP/1.x file carver with TCP sequence reassembly, chunked/gzip decoding, magic-byte MIME detection, SHA-256 hashing and per-session `<id>.bin` storage (`data/extracted/`) |
| `backend/ja3.py` | Hand-written TLS ClientHello parser, RFC 8701 GREASE filter and JA3 string/MD5 fingerprint generator |
| `backend/flows.py` | Bounded (20,000) Zeek `conn.log`-style connection summary table with simplified TCP `conn_state` tracking |
| `backend/rule_loader.py` | Strict `yaml.safe_load` loader, validator and thread-safe hot-reloading `RuleEngine` for `rules.yaml` |
| `rules.yaml` | External custom IDS rules (ships with the 5 risky-port rules, 2 disabled examples and an empty `ja3_blocklist`) |
| `backend/filters.py` | Pure packet query parser (`parse_query`, `matches`) supporting `proto:`, `ip:` (CIDR), `port:`, `alert:` and free text (including SNI, hostnames & JA3) |
| `backend/database.py` | Local SQLite session history store (`data/history.db`) with parameterized queries and thread lock |
| `backend/notifier.py` | Optional rate-limited Discord/Slack/generic JSON webhook notifier for High/Critical live alerts |
| `backend/pcap_handler.py` | Offline `.pcap`/`.pcapng` validation, streaming ingestion and `.pcap` export |
| `backend/threat_intel.py` | On-demand GeoIP (`ip-api.com`, plain HTTP), optional AbuseIPDB lookup, and on-demand reverse DNS (`socket.gethostbyaddr`) with 1 h TTL caches |
| `backend/anomaly_detector.py` | Stateful rule-based IDS engine (5 built-in rules) with wall-clock / capture-time sliding windows and cooldowns |
| `backend/ai_analyzer.py` | Gemini client (retry/fallback) and local Ollama client with shared SOC/Education prompts |
| `static/` | Single-page cockpit (`index.html`, `app.js`, `style.css`, `logo.png`) |
| `tests/` | Offline `pytest` suite (`test_ids_rules.py`, `test_filters.py`, `test_database.py`, `test_pcap_handler.py`, `test_notifier.py`, `test_ai_fallback.py`, `test_parser.py`, `test_stream.py`, `test_carver.py`, `test_ja3.py`, `test_flows.py`, `test_rule_loader.py`, `test_toolkit.py`) and live-server script (`live_endpoints.py`) |

### API

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Dashboard |
| `GET` | `/api/interfaces` | Capturable adapters, sniffer state and Ollama model name |
| `GET` | `/api/ai/providers` | Gemini configuration state and Ollama availability/model |
| `POST` | `/api/sniffer/start` | Start capture on `{ "interface": "<id>" }` |
| `POST` | `/api/sniffer/stop` | Stop capture (returns immediately; auto-saves session history if >0 packets) |
| `POST` | `/api/sniffer/clear` | Clear buffers, alerts, counters and last AI report summary |
| `GET` | `/api/stats` | Traffic summary used as AI context |
| `GET` | `/api/timeline` | Per-second (or auto-merged) packet/sec and bytes/sec session timeline |
| `GET` | `/api/packets` | Filter buffered packets (`?q=<query>&limit=500`); returns `400` with `errors` for invalid queries |
| `GET` | `/api/packets/{id}/inspect` | OSI layer breakdown, Hex + ASCII dump (up to 4 KB) and stream availability for a buffered packet (`404` if evicted) |
| `GET` | `/api/packets/{id}/stream` | Follow Stream reconstruction for a buffered TCP/UDP conversation (256 KB cap; `404` if evicted, `400` if non-TCP/UDP) |
| `GET` | `/api/files` | List carved HTTP/1.x files for the active session (newest first), skipped count and total bytes |
| `GET` | `/api/files/{id}/download` | Download a carved file by 16-hex ID (`application/octet-stream`, `Content-Disposition: attachment`, `nosniff`, `Content-Security-Policy: sandbox`) |
| `GET` | `/api/flows` | Zeek-style connection summary (`?sort=bytes\|packets\|duration\|start&limit=200&q=`, limit capped at 1000) |
| `GET` | `/api/rules` | Summary of loaded external `rules.yaml` rules, `ja3_blocklist` count and validation errors |
| `POST` | `/api/rules/reload` | Hot-reload `rules.yaml` (or `RULES_FILE`) thread-safely and return updated rule summary/errors |
| `POST` | `/api/history/save` | Manually save the current session summary to SQLite history |
| `GET` | `/api/history` | List saved session summaries (newest first, lightweight metadata) |
| `GET` | `/api/history/{id}` | Get full stored session summary (protocols, top talkers, alerts, AI summary) |
| `DELETE` | `/api/history/{id}` | Delete a saved session summary |
| `POST` | `/api/pcap/upload` | Upload raw `.pcap`/`.pcapng` bytes (`application/octet-stream`, optional `?filename=`, max 50 MB; auto-saves history) |
| `GET` | `/api/pcap/export` | Download captured session packets as `.pcap` |
| `GET` | `/api/intel/{ip}` | On-demand GeoIP + optional AbuseIPDB reputation lookup (private IPs answered locally) |
| `GET` | `/api/rdns/{ip}` | On-demand reverse DNS (PTR) lookup via system resolver (1 h cache; global IPs only, private/doc IPs return `null`) |
| `GET` | `/api/report` | Download session report (`?format=json\|csv\|md`) |
| `POST` | `/api/ai/chat` | `{ "question", "mode": "soc" \| "egitim", "provider": "gemini" \| "ollama" }` |
| `POST` | `/api/ai/explain-packet` | `{ "packet", "alert"?, "mode", "provider" }` |
| `WS` | `/ws/packets` | Live packets, alerts, status and PCAP reload events |

## Getting started (Windows)

### 1. Install Npcap (required for capture)

1. Download the installer from [npcap.com](https://npcap.com/#download).
2. During setup, tick **"Install Npcap in WinPcap API-compatible Mode"**.
3. Reboot if the installer asks you to.

### 2. Clone and create a virtual environment

```powershell
git clone https://github.com/AdTaGe/ai-packet-detective.git
cd ai-packet-detective
python -m venv venv
Set-ExecutionPolicy -Scope Process Bypass   # allow the venv activation script in this window only
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Python 3.10 or newer is required.

### 3. Configure environment variables (`.env`)

1. Create a free key at [Google AI Studio](https://aistudio.google.com/apikey) if you want cloud Gemini analysis.
2. Copy the template and set the keys you need:

```powershell
Copy-Item .env.example .env
notepad .env
```

Available settings in `.env.example`:

- `GEMINI_API_KEY`: Google Gemini API key (optional if you only use capture/IDS or local Ollama).
- `ABUSEIPDB_API_KEY`: optional AbuseIPDB v2 key to show reputation scores in the IP threat-intel drawer.
- `OLLAMA_URL`: local Ollama endpoint (default `http://localhost:11434`).
- `OLLAMA_MODEL`: local Ollama model name (default `llama3.2`).
- `ALERT_WEBHOOK_URL`: optional `http://` or `https://` webhook URL (Discord, Slack or generic JSON) for High/Critical live IDS alerts.
- `RULES_FILE`: optional path to a custom YAML rules file (defaults to `<project root>/rules.yaml`).

The `.env` file is git-ignored. Never commit it. Without a Gemini key, capture, offline PCAP analysis, IDS, GeoIP and Ollama still work.

### 4. Run as Administrator

Raw packet capture needs elevated privileges on most systems. Open **PowerShell as Administrator**, then:

```powershell
cd path\to\ai-packet-detective
Set-ExecutionPolicy -Scope Process Bypass   # allow the venv activation script in this window only
.\venv\Scripts\Activate.ps1
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>, pick your adapter, press **Başlat** (Start) and watch the traffic flow.

## Offline PCAP analysis

You do not need Npcap or Administrator privileges to analyze existing `.pcap` or `.pcapng` files:

1. Start the server normally (`python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000`).
2. Make sure live capture is stopped, then click **PCAP Yükle** in the top bar and pick a `.pcap` or `.pcapng` file (up to 50 MB).
3. Every packet is decoded and checked by the IDS using its original capture timestamp (`pkt.time`). The table shows the last 500 packets while KPI totals, traffic timeline, protocol stats, top talkers and alerts reflect the whole file.
4. Use **PCAP Kaydet** to save the current session's raw packets or **Rapor İndir** (`JSON`, `CSV`, `Markdown`) to export a full summary.

> **Privacy note on GeoIP & Reverse DNS:** clicking an external IP sends only that IP address to `ip-api.com` over plain HTTP (their free tier is HTTP-only) and, if `ABUSEIPDB_API_KEY` is set, to `api.abuseipdb.com` over HTTPS. Clicking **Sorgula** for Reverse DNS (or calling `GET /api/rdns/{ip}`) sends a PTR query for that global IP to your system DNS resolver. Neither lookup runs automatically in the background.

## Packet query bar

The search input above the packet table (and `GET /api/packets?q=...`) supports space-separated, case-insensitive tokens combined with **AND** logic. It also combines with the protocol filter chips and applies immediately to both incoming live WebSocket packets and loaded PCAP sessions.

| Token | Matches | Example |
|---|---|---|
| `proto:<name>` | Packet protocol (`tcp`, `udp`, `dns`, `http`, `https`, `icmp`, `arp`, `quic`) | `proto:dns` |
| `ip:<addr>` | Exact IPv4/IPv6 or CIDR subnet against `src_ip` or `dst_ip` | `ip:192.0.2.10`, `ip:192.0.2.0/24` |
| `port:<n>` | Source or destination port (`0`–`65535`) | `port:443` |
| `alert:<bool>` | Whether the packet triggered an IDS alert (`true` or `false`) | `alert:true` |
| `<text>` | Case-insensitive substring across IPs, ports, protocol, TCP flags, info, DNS query, TLS SNI and resolved hostname | `example.com` |

Combined example: `proto:dns ip:192.0.2.0/24 port:53 alert:true example.org`

Invalid tokens (such as `port:abc` or `ip:999.1.1.1`) are reported inline below the toolbar (and return HTTP `400` with `errors` on `/api/packets`).

## Session history

Session summaries are stored locally in an SQLite database at **`data/history.db`** (the `data/` directory and `*.db` / `*.sqlite3` files are created on demand and git-ignored so capture metadata never gets committed).

- **Automatic saves:** stopping a live capture with more than 0 packets, and finishing a PCAP upload.
- **Manual save:** click **Oturumu Kaydet** in the **Geçmiş** tab (or call `POST /api/history/save`).
- **Stored fields:** timestamps, source label + `live`/`pcap` type, total packet count, protocol counts, top talkers, up to 200 IDS alerts and the latest successful AI analysis answer (if any).
- **Read-only view:** clicking **Görüntüle** in the **Geçmiş** tab inspects the saved summary without touching or replacing your active packet buffer.

## HTTP file carving

The **Çıkarılan Dosyalar** tab (`backend/carver.py`) extracts files transferred over plaintext **HTTP/1.x** responses on any TCP port during both live capture and offline PCAP analysis.

- **Supported:** TCP sequence-number reassembly (out-of-order segments and exact retransmission deduplication), `Content-Length`, `Transfer-Encoding: chunked`, EOF-delimited responses (flushed on FIN/RST), HTTP keep-alive (multiple responses per connection), bounded `Content-Encoding: gzip` / `deflate` decompression (zip-bomb safe), magic-byte MIME sniffing (PNG, JPEG, GIF, PDF, ZIP, GZIP, 7z, RAR, PE, ELF), SHA-256 hashing and `Content-Disposition`/URI filename sanitization.
- **Not supported:** HTTP/2, encrypted HTTPS/TLS, HTTP request bodies (uploads), and extreme out-of-window TCP reordering beyond the per-flow cap.
- **Storage & limits:** carved files are stored as `data/extracted/<random-16-hex-id>.bin` (packet-supplied names are never used on disk) and are **wiped automatically** whenever you clear the session or upload a new PCAP. Caps: 20 MB per file, 16 KB HTTP headers, 64 concurrent connections (120 s idle timeout by capture time), 500 files / 500 MB per session.
- **Safety note:** **treat every carved file as untrusted.** Never open or execute carved binaries (PE/ELF executables are highlighted with a red badge, archives with an amber badge). Downloads are served with `Content-Type: application/octet-stream`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox` so carved HTML/SVG never renders on the dashboard origin.

## TLS JA3 fingerprinting

`backend/ja3.py` computes passive **JA3** fingerprints from complete TLS `ClientHello` packets (`SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats` joined by `-`, hashed with MD5).

- **GREASE handling:** RFC 8701 GREASE values (`0x0a0a`, `0x1a1a`, …, `0xfafa`) are stripped from ciphers, extensions and supported groups before hashing.
- **Session classification & search:** JA3 hashes are searchable via the query bar and shown in the packet inspector's **TLS** layer as `Engelli listede` (in `ja3_blocklist` — also raises a `ja3_blocklist` High IDS alert), `Nadir` (seen from 1 client IP and ≤ 2 times in the session) or `Yaygın`.
- **Caveats:** requires the complete ClientHello in a single TCP segment (split ClientHellos return no JA3). Modern Chrome/Chromium browsers randomize TLS extension order across connections, so their JA3 hash varies (JA4 is not implemented).

## Connection summary (Bağlantı Özeti)

The **Bağlantı Özeti** tab (`backend/flows.py`) aggregates every packet in the session (TCP, UDP, ICMP, ARP and other protocols, up to 20,000 flows) in a Zeek `conn.log`-style table. Clicking any row switches to the packet table and pre-fills `ip:<orig> ip:<resp>` (+ `port:<resp_p>` for TCP/UDP). Flows with outbound volume `≥ 1 MB` and `≥ 10×` inbound volume are flagged with an amber **Yüksek giden** chip.

| `conn_state` | Meaning |
|---|---|
| `S0` | TCP SYN seen from originator, no reply from responder |
| `REJ` | Connection attempt rejected (SYN answered with RST) |
| `S1` | Connection established (SYN + SYN-ACK seen), not yet closed |
| `SF` | Normal establishment and graceful close (FIN seen from both sides) |
| `RSTO` | Connection reset (RST) by originator |
| `RSTR` | Connection reset (RST) by responder |
| `OTH` | Mid-stream capture or other TCP state without initial SYN |
| `-` | Connectionless protocol (UDP, ICMP, ARP, other) |

## Custom IDS rules (`rules.yaml`)

Static signature rules and the JA3 blocklist live in **`rules.yaml`** at the repository root (override the path with the `RULES_FILE` environment variable). The shipped file includes the five risky-port rules (ports 21, 23, 1337, 4444, 6667), two disabled example rules and an empty `ja3_blocklist`. Use the **Kuralları Yeniden Yükle** button in the **IDS Uyarıları** tab (or `POST /api/rules/reload`) to hot-reload changes without restarting the server.

| Field | Required | Description |
|---|---|---|
| `id` | Yes | Unique rule ID matching `[A-Za-z0-9_-]{1,64}` |
| `name` | Yes | Alert title shown in the dashboard and reports |
| `severity` | Yes | `low`, `medium`, `high` or `critical` (lowercase) |
| `enabled` | No | `true` (default) or `false` |
| `protocol` | No | `any` (default), `tcp`, `udp`, `icmp`, `dns`, `http`, `https`, `arp` |
| `port`, `src_port`, `dst_port` | No* | Integer or list of integers (`0`–`65535`); `port` matches either side |
| `ip`, `src_ip`, `dst_ip` | No* | IPv4/IPv6 address or CIDR (e.g. `192.0.2.0/24`); `ip` matches either side |
| `payload_contains` | No* | Case-insensitive substring matched against the first 4,096 bytes of transport payload |
| `payload_regex` | No* | Pre-compiled Python regex matched against the first 4,096 bytes decoded as `latin-1` |
| `description` | No | Optional template; only `{src_ip}`, `{dst_ip}`, `{src_port}`, `{dst_port}`, `{protocol}` are substituted |
| `cooldown_seconds` | No | Per `(rule id, src_ip, dst_ip)` cooldown in seconds (default `60`) |

<sub>*All conditions in a rule are ANDed; every rule must define at least one condition besides `protocol`. Files are capped at 1 MB and loaded strictly with `yaml.safe_load`. Invalid rules are skipped and reported in the UI without crashing.</sub>

```yaml
rules:
  - id: RISKY-PORT-23
    name: "Orta Risk: Telnet (Şifresiz Uzak Erişim)"
    severity: medium
    enabled: true
    protocol: tcp
    port: 23
    description: "{src_ip}:{src_port} <-> {dst_ip}:{dst_port} üzerinde Telnet trafiği."
    cooldown_seconds: 60

ja3_blocklist: []
```

## Webhook alerting

Set `ALERT_WEBHOOK_URL` in `.env` to forward **High** and **Critical** live IDS alerts in the background (5 s timeout; never blocks packet capture or logs the raw webhook URL). Leave it unset to keep notifications disabled.

- **Supported formats (auto-detected from URL):**
  - **Discord** (`discord.com/api/webhooks/...` or `discordapp.com/...`): `{"username": "AI Packet Detective", "content": "..."}`
  - **Slack** (`hooks.slack.com/...`): `{"text": "..."}`
  - **Generic JSON** (any other `http://` or `https://` URL): `{"source": "ai-packet-detective", "alert": {...}}`
- **Rate limits & burst protection:**
  - Per `(rule, src_ip)` cooldown of **300 seconds**
  - Global cap of **10 messages per minute** (excess alerts are dropped, not queued)
  - Offline PCAP alerts are **not** sent by default (`NOTIFY_OFFLINE_ALERTS = False` in `backend/notifier.py`)

> **Privacy note on webhooks:** when `ALERT_WEBHOOK_URL` is configured, alert metadata — including source/destination IP addresses, protocol, rule name and alert description — is sent to that external webhook endpoint. Only configure a webhook destination that is authorized to receive your network alert details.

## Local LLM (Ollama)

To run the AI analyst completely offline with [Ollama](https://ollama.com):

```powershell
ollama serve
ollama pull llama3.2
```

Set `OLLAMA_URL` / `OLLAMA_MODEL` in `.env` if you use a custom host or model, then select **Ollama (Local)** in the AI panel header. Your selection is saved in browser `localStorage` and uses the same SOC Expert / Education prompts as Gemini.

## Tests

Install the dev test dependency (`pytest`) and run the fully offline test suite (no internet, Npcap, Administrator privileges or Gemini key required):

```powershell
pip install -r requirements-dev.txt
python -m pytest -q
```

To run the live end-to-end endpoint checks against a running server (capture checks require Npcap + Administrator):

```powershell
python tests\live_endpoints.py http://127.0.0.1:8000
# add --no-ai to skip the Gemini calls
```

## Ethical use disclaimer

This project is built for **education and for monitoring networks you own or are explicitly authorized to monitor**. Capturing other people's traffic without permission may be illegal (e.g. under wiretapping, privacy and computer-misuse laws) and violates their privacy, and any PCAP files you analyze must be ones you are authorized to inspect. Packet summaries are sent to Google's Gemini API when you use the cloud AI features (use local Ollama if traffic cannot leave your machine), and clicking an external IP sends that IP to `ip-api.com` over plain HTTP, so do not use external lookups or cloud AI on traffic containing data you are not allowed to share. The IDS rules are intentionally simple and are not a replacement for a production security product. The authors accept no liability for misuse.

## License

Released under the [MIT License](LICENSE).
