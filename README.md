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

- **Live capture:** Scapy sniffer in a background thread with instant, non-blocking stop/start; virtual Windows sub-drivers (WFP, QoS, WAN Miniport, Teredo, Bluetooth, etc.) are filtered from the adapter list.
- **Protocol decoding:** source/destination IP:port, TCP flags (SYN, SYN-ACK, ACK, PSH, FIN, RST), DNS queries, HTTP request lines and a safe 200-character plaintext payload preview.
- **Rule-based IDS** with per-rule cooldowns to avoid alert spam:
  | Rule | Trigger | Severity |
  |---|---|---|
  | Cleartext credentials | `password`, `user`, `login`, `token`, `auth` in HTTP (port 80) payloads | High |
  | SYN port scan | One source hits more than 15 distinct ports with SYN within 5 s | Critical |
  | ARP spoofing | The same IP is announced from different MAC addresses | Critical |
  | Risky ports | Telnet (23), FTP (21), common reverse-shell/IRC ports (4444, 1337, 6667) | Medium |
- **AI SOC analyst (Gemini):**
  - *SOC Expert* mode: at most four terse bullets (communication summary, dominant activity, anomaly and risk verdict, optional action).
  - *Education* mode: detailed, teaching-oriented explanations of ports, flags and protocols.
  - One-click "explain this packet / alert", quick prompts and free-form chat grounded in a statistical summary of the last 500 packets.
- **Resilient AI calls:** `gemini-2.5-pro` first, automatic fallback to `gemini-2.5-flash` on 503/429 (then `gemini-3.5-flash-lite` and `gemini-3.1-flash-lite` as a last-resort safety net for keys without 2.5 access), exponential backoff (3 attempts per model), 30 s request timeout, and a clean "service busy" message instead of raw API errors. The send button is locked while a request is in flight.
- **NOC cockpit UI:** a single 100vh screen with KPI cards, tabbed views (live feed, IDS alerts with unread badge, protocol charts and top talkers), protocol filters, search, auto-scroll and a packet detail modal. Built with vanilla JS, Tailwind (CDN) and Chart.js, with no build step.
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
| `backend/main.py` | FastAPI app: REST endpoints, WebSocket broadcaster, thread to asyncio bridge |
| `backend/sniffer.py` | Interface discovery, Scapy capture thread, packet parsing, traffic summary |
| `backend/anomaly_detector.py` | Rule-based IDS engine with sliding windows and cooldowns |
| `backend/ai_analyzer.py` | Gemini client, SOC/Education prompts, retry, fallback and timeout logic |
| `static/` | Single-page cockpit (`index.html`, `app.js`, `style.css`, `logo.png`) |
| `tests/` | End-to-end endpoint test and offline AI fallback test |

### API

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Dashboard |
| `GET` | `/api/interfaces` | Capturable adapters and sniffer state |
| `POST` | `/api/sniffer/start` | Start capture on `{ "interface": "<id>" }` |
| `POST` | `/api/sniffer/stop` | Stop capture (returns immediately) |
| `POST` | `/api/sniffer/clear` | Clear buffers, alerts and counters |
| `GET` | `/api/stats` | Traffic summary used as AI context |
| `POST` | `/api/ai/chat` | `{ "question", "mode": "soc" \| "egitim" }` |
| `POST` | `/api/ai/explain-packet` | `{ "packet", "alert"?, "mode" }` |
| `WS` | `/ws/packets` | Live packets, alerts and status events |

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

### 3. Add your Gemini API key

1. Create a free key at [Google AI Studio](https://aistudio.google.com/apikey).
2. Copy the template and paste your key:

```powershell
Copy-Item .env.example .env
notepad .env   # GEMINI_API_KEY=your_gemini_api_key_here
```

The `.env` file is git-ignored. Never commit it. Without a key, capture and IDS still work; only the AI panel is disabled.

### 4. Run as Administrator

Raw packet capture needs elevated privileges on most systems. Open **PowerShell as Administrator**, then:

```powershell
cd path\to\ai-packet-detective
Set-ExecutionPolicy -Scope Process Bypass   # allow the venv activation script in this window only
.\venv\Scripts\Activate.ps1
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>, pick your adapter, press **Başlat** (Start) and watch the traffic flow.

## Tests

```powershell
# Offline: retry / fallback / error-message logic (no API calls)
python tests\test_ai_fallback.py

# End-to-end against a running server (capture tests need Npcap + Administrator)
python tests\test_endpoints.py http://127.0.0.1:8000
# add --no-ai to skip the Gemini calls
```

## Ethical use disclaimer

This project is built for **education and for monitoring networks you own or are explicitly authorized to monitor**. Capturing other people's traffic without permission may be illegal (e.g. under wiretapping, privacy and computer-misuse laws) and violates their privacy. Packet summaries are sent to Google's Gemini API when you use the AI features, so do not use the AI panel on traffic containing data you are not allowed to share. The IDS rules are intentionally simple and are not a replacement for a production security product. The authors accept no liability for misuse.

## License

Released under the [MIT License](LICENSE).
