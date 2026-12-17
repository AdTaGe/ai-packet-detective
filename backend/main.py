"""
AI Paket Dedektifi - FastAPI Web Sunucusu, REST API ve WebSocket Yöneticisi.

Çalıştırma (Proje kök dizininden):
    python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

Mimari Notu (Thread -> Asyncio Köprüsü):
    Scapy paket yakalayıcısı ayrı bir işletim sistemi thread'i içinde senkron
    olarak çalışır; FastAPI ve WebSocket ise tek bir `asyncio` olay döngüsü
    (event loop) üzerinde asenkron çalışır.
    Bir thread içinden doğrudan `await websocket.send_json()` çağırmak güvenli
    değildir. Bu nedenle sunucu açılışında (`lifespan`) aktif event loop yakalanır,
    Scapy thread'i her yeni olayı `loop.call_soon_threadsafe()` ile bir
    `asyncio.Queue` kuyruğuna bırakır ve arka plandaki asenkron yayıncı görev
    (broadcaster task) kuyruktaki olayları bağlı tüm tarayıcılara anlık gönderir.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# Proje kök dizinini __file__ bazlı hesapla (nereden çalıştırılırsa çalışsın doğru yolu bulur)
BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

# .env dosyasını proje kökünden yükle (GEMINI_API_KEY vb.)
load_dotenv(dotenv_path=BASE_DIR / ".env")

from backend.ai_analyzer import AIAnalyzer  # noqa: E402
from backend.carver import is_valid_file_id  # noqa: E402
from backend.database import SessionHistoryDB  # noqa: E402
from backend.filters import matches as packet_matches, parse_query  # noqa: E402
from backend.notifier import WebhookNotifier  # noqa: E402
from backend.parser import (  # noqa: E402
    _extract_flow_tuple,
    dissect_layers,
    hex_dump,
    reconstruct_stream,
)
from backend.pcap_handler import (  # noqa: E402
    MAX_PCAP_BYTES,
    PCAP_MEDIA_TYPE,
    PcapError,
    export_filename,
    ingest_capture_bytes,
    packets_to_pcap_bytes,
    too_large_error,
)
from backend.sniffer import PacketSniffer, SnifferStartError  # noqa: E402
from backend.threat_intel import ThreatIntelError, ThreatIntelService  # noqa: E402


# ---------------------------------------------------------------------------
# WebSocket Bağlantı Yöneticisi
# ---------------------------------------------------------------------------
class ConnectionManager:
    """Aktif tarayıcı WebSocket bağlantılarını yönetir ve toplu yayın (broadcast) yapar."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self._connections.discard(websocket)

    async def broadcast_json(self, message: dict[str, Any]) -> None:
        """Bağlı tüm WebSocket istemcilerine JSON mesajı gönderir; kopanları temizler."""
        if not self._connections:
            return

        stale: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)

        for ws in stale:
            self._connections.discard(ws)


# ---------------------------------------------------------------------------
# Uygulama Bileşenleri ve Event Loop Köprüsü
# ---------------------------------------------------------------------------
ws_manager = ConnectionManager()
sniffer = PacketSniffer(max_packets=500, max_alerts=200)
ai_analyzer = AIAnalyzer()
threat_intel = ThreatIntelService()
history_db = SessionHistoryDB(lazy=True)
notifier = WebhookNotifier()

# Oturum raporu için en son başarılı AI analizini saklar
_last_ai_analysis: dict[str, Any] | None = None

_event_loop: asyncio.AbstractEventLoop | None = None
_event_queue: asyncio.Queue[dict[str, Any]] | None = None
_broadcaster_task: asyncio.Task[None] | None = None


def _enqueue_from_thread(event: dict[str, Any]) -> None:
    """
    Scapy thread'i tarafından çağrılır. Olayı thread-safe biçimde FastAPI'nin
    event loop kuyruğuna aktarır. Kuyruk aşırı trafikte dolarsa eski paket
    olayını düşürerek (backpressure) bellek patlamasını önler; güvenlik uyarılarına
    öncelik verir.
    """
    loop = _event_loop
    queue = _event_queue
    if loop is None or queue is None or loop.is_closed():
        return

    def _safe_put() -> None:
        if queue.full():
            # Kuyruk doluysa en eski olayı atıp yeniye yer aç
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            pass

    try:
        loop.call_soon_threadsafe(_safe_put)
    except RuntimeError:
        # Sunucu kapanırken event loop kapanmış olabilir
        pass


async def _broadcast_worker() -> None:
    """`asyncio.Queue` kuyruğundan paket/uyarı olaylarını alıp WebSocket'e yayınlar."""
    assert _event_queue is not None
    while True:
        event = await _event_queue.get()
        try:
            # Canlı IDS uyarıları için isteğe bağlı webhook bildirimi (bloklamadan)
            if event.get("type") == "alert" and isinstance(event.get("alert"), dict):
                notifier.notify(event["alert"], offline=False)
            await ws_manager.broadcast_json(event)
        finally:
            _event_queue.task_done()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """FastAPI başlangıç (startup) ve kapanış (shutdown) yaşam döngüsü yönetimi."""
    global _event_loop, _event_queue, _broadcaster_task

    # Startup: Çalışan asyncio event loop'u yakala ve kuyruk yayıncısını başlat
    _event_loop = asyncio.get_running_loop()
    _event_queue = asyncio.Queue(maxsize=2000)
    sniffer.set_event_callback(_enqueue_from_thread)
    _broadcaster_task = asyncio.create_task(_broadcast_worker())

    try:
        yield
    finally:
        # Shutdown: Sniffer thread'ini ve yayıncı görevi temizce sonlandır
        sniffer.stop()
        sniffer.set_event_callback(None)
        if _broadcaster_task is not None:
            _broadcaster_task.cancel()
            try:
                await _broadcaster_task
            except asyncio.CancelledError:
                pass


app = FastAPI(
    title="AI Paket Dedektifi",
    description="Canlı Ağ Trafiği Analiz Aracı, Kural Tabanlı IDS ve Gemini AI Siber Güvenlik Asistanı",
    version="1.0.0",
    lifespan=lifespan,
)

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


class LocalOnlyMiddleware:
    """
    Yabancı sitelerin yerel API'ye erişmesini engeller (CSRF / DNS rebinding / WebSocket hijacking).
    Sunucu 127.0.0.1'e bağlı olsa da tarayıcıda açık başka bir site, kullanıcının tarayıcısı
    üzerinden buraya istek atabilir; Host yerel değilse veya Origin başka bir siteyse reddedilir.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] in ("http", "websocket"):
            headers = dict(scope["headers"])
            host = headers.get(b"host", b"").decode("latin-1")
            origin = headers.get(b"origin", b"").decode("latin-1")
            hostname = host.rsplit(":", 1)[0] if not host.endswith("]") else host
            # Origin yoksa (curl, test istemcisi) yalnızca Host kontrolü yeterli
            if hostname not in ALLOWED_HOSTS or (origin and origin.split("://", 1)[-1] != host):
                if scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 1008})
                else:
                    response = JSONResponse({"ok": False, "error": "Yetkisiz kaynak"}, status_code=403)
                    await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


app.add_middleware(LocalOnlyMiddleware)

# Statik dosyaları (style.css, app.js) __file__ bazlı yoldan sun
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------------------------------------------------------------------------
# Pydantic İstek Şemaları
# ---------------------------------------------------------------------------
class StartSnifferRequest(BaseModel):
    interface: str = Field(..., min_length=1, description="Dinlenecek ağ arayüzü kimliği")
    label: str | None = Field(default=None, description="Kullanıcıya gösterilecek okunabilir arayüz adı")


class ChatMessage(BaseModel):
    role: str = Field(..., description="'user' veya 'assistant'")
    content: str = Field(..., description="Mesaj metni")


class AIChatRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000, description="Kullanıcının sorusu")
    history: list[ChatMessage] = Field(default_factory=list, description="Opsiyonel kısa sohbet geçmişi")
    mode: Literal["soc", "egitim"] = Field(
        default="soc",
        description="Analiz modu: 'soc' (kısa uzman triyaj) veya 'egitim' (öğretici anlatım)",
    )
    provider: Literal["gemini", "ollama"] = Field(
        default="gemini",
        description="Yapay zeka sağlayıcısı: 'gemini' (bulut) veya 'ollama' (yerel)",
    )


class AIExplainPacketRequest(BaseModel):
    packet: dict[str, Any] = Field(..., description="Açıklanacak ağ paketi nesnesi")
    alert: dict[str, Any] | None = Field(default=None, description="Varsa ilişkili güvenlik uyarısı")
    mode: Literal["soc", "egitim"] = Field(
        default="soc",
        description="Analiz modu: 'soc' (kısa uzman triyaj) veya 'egitim' (öğretici anlatım)",
    )
    provider: Literal["gemini", "ollama"] = Field(
        default="gemini",
        description="Yapay zeka sağlayıcısı: 'gemini' (bulut) veya 'ollama' (yerel)",
    )


# ---------------------------------------------------------------------------
# Oturum Raporu Yardımcıları (JSON / CSV / Markdown)
# ---------------------------------------------------------------------------
NO_AI_ANALYSIS_TEXT = "Henüz AI analizi yok"


def _record_last_ai_analysis(
    result: dict[str, Any],
    mode: str,
    provider: str,
    kind: str,
) -> None:
    """Başarılı AI yanıtını rapor dışa aktarımı için bellekte tutar."""
    global _last_ai_analysis
    if not result.get("ok") or not result.get("answer"):
        return
    _last_ai_analysis = {
        "answer": str(result["answer"]),
        "mode": mode,
        "model": str(result.get("model") or ""),
        "provider": str(result.get("provider") or provider),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "kind": kind,
    }


def _build_session_report() -> dict[str, Any]:
    """Sniffer istatistikleri, tüm uyarılar ve son AI analizinden yapısal rapor üretir."""
    raw = sniffer.get_report_data()
    total_packets = int(raw["total_packets"])
    proto_counts: dict[str, int] = raw["protocol_counts"]
    proto_total = sum(proto_counts.values()) or total_packets or 1

    protocol_breakdown = [
        {
            "protocol": proto,
            "count": count,
            "percent": round((count / proto_total) * 100.0, 2) if proto_counts else 0.0,
        }
        for proto, count in sorted(proto_counts.items(), key=lambda item: (-item[1], item[0]))
    ]

    top_talkers = [
        {"ip": ip, "packets": count}
        for ip, count in raw["top_talkers"]
    ]

    latest_ai = (
        dict(_last_ai_analysis)
        if _last_ai_analysis is not None
        else {
            "answer": NO_AI_ANALYSIS_TEXT,
            "mode": None,
            "model": None,
            "provider": None,
            "timestamp": None,
        }
    )

    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source": raw["source_label"] or "Belirtilmedi",
        "source_kind": raw["source_kind"] or "none",
        "total_packets": total_packets,
        "total_alerts": int(raw["alert_total"]),
        "protocol_breakdown": protocol_breakdown,
        "top_talkers": top_talkers,
        "flows": raw.get("flows", []),
        "alerts": raw["alerts"],
        "latest_ai_analysis": latest_ai,
    }


def _render_report_csv(report: dict[str, Any]) -> str:
    """Raporu `csv` modülü ile tek düz tablo (section,key,value,extra) olarak yazar."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["section", "key", "value", "extra"])

    writer.writerow(["meta", "generated_at", report["generated_at"], ""])
    writer.writerow(["meta", "source", report["source"], report["source_kind"]])
    writer.writerow(["meta", "total_packets", report["total_packets"], ""])
    writer.writerow(["meta", "total_alerts", report["total_alerts"], ""])

    for item in report["protocol_breakdown"]:
        writer.writerow(["protocol", item["protocol"], item["count"], f"{item['percent']:.2f}%"])

    for rank, talker in enumerate(report["top_talkers"], start=1):
        writer.writerow(["top_talker", talker["ip"], talker["packets"], f"rank={rank}"])

    for alert in report["alerts"]:
        key = f"{alert.get('timestamp', '')} [{alert.get('severity', '')}] {alert.get('title', '')}"
        flow = f"{alert.get('src_ip', '-')} -> {alert.get('dst_ip', '-')}"
        writer.writerow(["alert", key, flow, alert.get("description", "")])

    ai_info = report["latest_ai_analysis"]
    if ai_info.get("timestamp"):
        meta_str = f"{ai_info.get('provider') or ''}/{ai_info.get('model') or ''} ({ai_info.get('mode') or ''}) @ {ai_info['timestamp']}"
        writer.writerow(["ai_analysis", meta_str, ai_info.get("answer", ""), ""])
    else:
        writer.writerow(["ai_analysis", "status", NO_AI_ANALYSIS_TEXT, ""])

    return buf.getvalue()


def _md_cell(value: Any) -> str:
    """Markdown tablo hücrelerindeki dikey çizgi (`|`) ve satır sonlarını güvenli biçimde kaçar."""
    text = "-" if value is None or value == "" else str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _render_report_markdown(report: dict[str, Any]) -> str:
    """Oturum raporunu okunabilir Markdown başlık ve tablolarına dönüştürür."""
    lines: list[str] = [
        "# AI Paket Dedektifi — Oturum Raporu",
        "",
        "## Özet",
        "",
        "| Alan | Değer |",
        "| --- | --- |",
        f"| Oluşturulma Zamanı | {_md_cell(report['generated_at'])} |",
        f"| Kaynak | {_md_cell(report['source'])} |",
        f"| Toplam Paket | {_md_cell(report['total_packets'])} |",
        f"| Toplam IDS Uyarısı | {_md_cell(report['total_alerts'])} |",
        "",
        "## Protokol Dağılımı",
        "",
    ]

    if report["protocol_breakdown"]:
        lines.extend(["| Protokol | Paket Sayısı | Oran (%) |", "| --- | ---: | ---: |"])
        for item in report["protocol_breakdown"]:
            lines.append(
                f"| {_md_cell(item['protocol'])} | {item['count']} | {item['percent']:.2f}% |"
            )
    else:
        lines.append("_Henüz protokol verisi yok._")

    lines.extend(["", "## En Çok Konuşan IP'ler (İlk 10)", ""])
    if report["top_talkers"]:
        lines.extend(["| Sıra | IP Adresi | Paket Sayısı |", "| ---: | --- | ---: |"])
        for rank, talker in enumerate(report["top_talkers"], start=1):
            lines.append(f"| {rank} | {_md_cell(talker['ip'])} | {talker['packets']} |")
    else:
        lines.append("_Henüz IP trafiği yok._")

    lines.extend(["", "## Bağlantı Özeti (En Yüksek 50 Akış)", ""])
    report_flows = report.get("flows") or []
    if report_flows:
        lines.extend(
            [
                "| UID | Proto / Servis | Başlatıcı | Hedef | Alan Adı | Süre (sn) | Giden B | Gelen B | Durum | Uyarı |",
                "| --- | --- | --- | --- | --- | ---: | ---: | ---: | --- | ---: |",
            ]
        )
        for fl in report_flows[:50]:
            proto_svc = f"{fl.get('proto', '-')}/{fl.get('service', '-')}"
            orig = f"{fl.get('orig_h', '-')}:{fl['orig_p']}" if fl.get("orig_p") is not None else str(fl.get("orig_h", "-"))
            resp = f"{fl.get('resp_h', '-')}:{fl['resp_p']}" if fl.get("resp_p") is not None else str(fl.get("resp_h", "-"))
            lines.append(
                f"| {_md_cell(fl.get('uid'))} "
                f"| {_md_cell(proto_svc)} "
                f"| {_md_cell(orig)} "
                f"| {_md_cell(resp)} "
                f"| {_md_cell(fl.get('hostname') or '-')} "
                f"| {fl.get('duration', 0):.2f} "
                f"| {int(fl.get('orig_bytes', 0))} "
                f"| {int(fl.get('resp_bytes', 0))} "
                f"| {_md_cell(fl.get('conn_state'))} "
                f"| {int(fl.get('alerts', 0))} |"
            )
    else:
        lines.append("_Henüz bağlantı akışı yok._")

    lines.extend(["", "## IDS Güvenlik Uyarıları", ""])
    if report["alerts"]:
        lines.extend(
            [
                "| Zaman | Önem | Başlık | Kaynak | Hedef | Açıklama |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for alert in report["alerts"]:
            lines.append(
                f"| {_md_cell(alert.get('timestamp'))} "
                f"| {_md_cell(alert.get('severity'))} "
                f"| {_md_cell(alert.get('title'))} "
                f"| {_md_cell(alert.get('src_ip'))} "
                f"| {_md_cell(alert.get('dst_ip'))} "
                f"| {_md_cell(alert.get('description'))} |"
            )
    else:
        lines.append("_Bu oturumda IDS uyarısı tetiklenmedi._")

    lines.extend(["", "## Son AI Analizi", ""])
    ai_info = report["latest_ai_analysis"]
    if ai_info.get("timestamp"):
        lines.extend(
            [
                f"- **Sağlayıcı / Model:** {_md_cell(ai_info.get('provider'))} / {_md_cell(ai_info.get('model'))}",
                f"- **Mod:** {_md_cell(ai_info.get('mode'))}",
                f"- **Zaman:** {_md_cell(ai_info.get('timestamp'))}",
                "",
                str(ai_info.get("answer", "")),
            ]
        )
    else:
        lines.append(NO_AI_ANALYSIS_TEXT)

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Frontend ve REST API Uç Noktaları
# ---------------------------------------------------------------------------
@app.get("/")
async def serve_dashboard() -> FileResponse:
    """Ana SOC kontrol paneli HTML sayfasını sunar."""
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/interfaces")
async def get_interfaces() -> dict[str, Any]:
    """Sistemdeki ağ arayüzlerini okunabilir isimleriyle ve güncel durumla döner."""
    interfaces = await asyncio.to_thread(sniffer.list_interfaces)
    _, ollama_model = ai_analyzer.get_ollama_config()
    return {
        "ok": True,
        "interfaces": interfaces,
        "is_running": sniffer.is_running,
        "active_interface": sniffer.active_interface,
        "active_interface_label": sniffer.active_interface_label,
        "source_kind": sniffer.source_kind,
        "ai_configured": ai_analyzer.is_configured(),
        "ollama_model": ollama_model,
    }


@app.get("/api/ai/providers")
async def get_ai_providers() -> dict[str, Any]:
    """Gemini yapılandırma durumu ve yerel Ollama model/erişilebilirlik bilgisini döner."""
    info = await ai_analyzer.get_providers_info(probe_ollama=True)
    return {"ok": True, **info}


@app.post("/api/sniffer/start")
async def start_sniffer(payload: StartSnifferRequest) -> JSONResponse:
    """Seçilen ağ kartında canlı paket yakalamayı başlatır."""
    try:
        result = await asyncio.to_thread(sniffer.start, payload.interface, payload.label)
        return JSONResponse(status_code=200, content={"ok": True, **result})
    except SnifferStartError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content={"ok": False, "error": exc.message},
        )
    except Exception as exc:
        return JSONResponse(
            status_code=500,
            content={
                "ok": False,
                "error": f"Paket yakalama başlatılırken beklenmeyen hata oluştu: {exc}",
            },
        )


def _save_current_session_to_history(source_type_override: str | None = None) -> int | None:
    """Mevcut sniffer oturumunun özetini SQLite geçmiş veritabanına kaydeder."""
    raw = sniffer.get_report_data()
    total_packets = int(raw["total_packets"])
    if total_packets <= 0:
        return None

    source_type = source_type_override or (
        raw["source_kind"] if raw["source_kind"] in ("live", "pcap") else "live"
    )
    source = raw["source_label"] or ("Canlı Yakalama" if source_type == "live" else "PCAP")
    top_talkers = [{"ip": ip, "packets": count} for ip, count in raw["top_talkers"]]
    ai_summary = _last_ai_analysis["answer"] if _last_ai_analysis is not None else None
    ended_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    created_at = raw.get("started_at") or ended_at

    return history_db.save_session(
        created_at=created_at,
        ended_at=ended_at,
        source=source,
        source_type=source_type,
        total_packets=total_packets,
        protocol_counts=raw["protocol_counts"],
        alert_count=int(raw["alert_total"]),
        alerts=raw["alerts"],
        top_talkers=top_talkers,
        ai_summary=ai_summary,
    )


@app.post("/api/sniffer/stop")
async def stop_sniffer() -> dict[str, Any]:
    """Aktif paket yakalamayı güvenli şekilde durdurur ve >0 paket varsa oturumu geçmişe kaydeder."""
    result = await asyncio.to_thread(sniffer.stop)
    saved_session_id: int | None = None
    if result.get("was_running"):
        saved_session_id = await asyncio.to_thread(_save_current_session_to_history, "live")
    return {"ok": True, "saved_session_id": saved_session_id, **result}


@app.post("/api/sniffer/clear")
async def clear_sniffer_data() -> dict[str, Any]:
    """Backend ring buffer'ını, alarmları, sayaçları ve son AI rapor özetini sıfırlar."""
    global _last_ai_analysis
    sniffer.clear()
    _last_ai_analysis = None
    await ws_manager.broadcast_json({"type": "cleared"})
    return {"ok": True, "message": "Trafik kayıtları ve güvenlik uyarıları temizlendi."}


@app.get("/api/stats")
async def get_stats() -> dict[str, Any]:
    """Güncel trafik özet istatistiklerini döner."""
    return {"ok": True, "summary": sniffer.get_traffic_summary()}


@app.get("/api/timeline")
async def get_timeline() -> dict[str, Any]:
    """Oturum boyunca saniyelik (veya birleştirilmiş) paket/sn ve bayt/sn zaman serisini döner."""
    return {"ok": True, **sniffer.get_timeline()}


@app.get("/api/packets")
async def get_filtered_packets(
    q: str = Query(
        default="",
        description="Paket filtre sorgusu (ör. proto:dns ip:192.0.2.0/24 port:53 alert:true)",
    ),
    limit: int = Query(default=500, ge=1, le=2000, description="Döndürülecek en fazla paket sayısı"),
) -> JSONResponse:
    """Hafızadaki paket tamponunu yapılandırılmış sorgu diliyle sunucu tarafında filtreler."""
    flt = parse_query(q)
    if not flt.is_valid:
        return JSONResponse(
            status_code=400,
            content={
                "ok": False,
                "query": q,
                "packets": [],
                "total": 0,
                "matched": 0,
                "errors": flt.errors,
            },
        )

    buffered = sniffer.get_packets()
    matched = [pkt for pkt in buffered if packet_matches(pkt, flt)]
    return JSONResponse(
        status_code=200,
        content={
            "ok": True,
            "query": q,
            "packets": matched[-limit:],
            "total": len(buffered),
            "matched": len(matched),
            "errors": [],
        },
    )


@app.get("/api/packets/{packet_id}/inspect")
async def inspect_packet(packet_id: int) -> JSONResponse:
    """
    Halka tampondaki bir paketin katman katman ayrıştırılmış alanlarını,
    Hex + ASCII dökümünü ve konuşma takibi (Follow Stream) uygunluğunu döner.
    """
    found = sniffer.get_packet_and_raw(packet_id)
    if found is None:
        return JSONResponse(
            status_code=404,
            content={
                "ok": False,
                "error": "Bu paket artık son 500 paketlik halka tampondan çıktığı için incelenemiyor.",
            },
        )

    parsed, raw_pkt = found

    def _build_inspection() -> dict[str, Any]:
        layers = dissect_layers(raw_pkt)
        try:
            raw_bytes = bytes(raw_pkt)
        except Exception:
            raw_bytes = b""
        hex_info = hex_dump(raw_bytes)
        flow = _extract_flow_tuple(raw_pkt)
        stream_info = {
            "available": flow is not None,
            "protocol": flow[0] if flow is not None else None,
        }
        ja3_info = None
        if parsed.get("ja3"):
            ja3_info = {
                "hash": parsed["ja3"],
                "string": parsed.get("ja3_string") or "",
                "status": sniffer.classify_ja3(parsed["ja3"]),
            }
        return {
            "ok": True,
            "packet": parsed,
            "layers": layers,
            "hex": hex_info,
            "stream": stream_info,
            "ja3": ja3_info,
        }

    payload = await asyncio.to_thread(_build_inspection)
    return JSONResponse(status_code=200, content=payload)


@app.get("/api/packets/{packet_id}/stream")
async def follow_packet_stream(packet_id: int) -> JSONResponse:
    """Seçilen TCP veya UDP paketinin tampondaki konuşma akışını yeniden kurar (Follow Stream)."""
    found = sniffer.get_packet_and_buffer(packet_id)
    if found is None:
        return JSONResponse(
            status_code=404,
            content={
                "ok": False,
                "error": "Bu paket artık son 500 paketlik halka tampondan çıktığı için konuşma takip edilemiyor.",
            },
        )

    _parsed, raw_pkt, raw_buffer = found
    try:
        stream_data = await asyncio.to_thread(reconstruct_stream, raw_pkt, raw_buffer)
    except ValueError as exc:
        return JSONResponse(
            status_code=400,
            content={"ok": False, "error": str(exc)},
        )

    return JSONResponse(status_code=200, content={"ok": True, **stream_data})


@app.get("/api/files")
async def list_carved_files() -> dict[str, Any]:
    """Oturum boyunca HTTP/1.x trafiğinden çıkarılan dosyaları en yeniden eskiye listeler."""
    return {"ok": True, **sniffer.get_files_summary()}


@app.get("/api/files/{file_id}/download")
async def download_carved_file(file_id: str) -> Response:
    """
    Çıkarılan dosyayı yalnızca bellek içi dizinden doğrulayarak güvenli indirme
    başlıklarıyla sunar (tarayıcıda asla satır içi çalıştırılmaz).
    """
    if not is_valid_file_id(file_id):
        return JSONResponse(
            status_code=404,
            content={"ok": False, "error": "Dosya bulunamadı."},
        )

    found = sniffer.get_carved_file(file_id)
    if found is None:
        return JSONResponse(
            status_code=404,
            content={"ok": False, "error": "Dosya bulunamadı."},
        )

    meta, file_path = found
    if not file_path.is_file():
        return JSONResponse(
            status_code=404,
            content={"ok": False, "error": "Dosya diskte bulunamadı."},
        )

    safe_name = str(meta.get("filename") or "file").replace('"', "").replace("\r", "").replace("\n", "")
    return FileResponse(
        path=file_path,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "sandbox",
        },
    )


@app.get("/api/flows")
async def list_flows(
    sort: Literal["bytes", "packets", "duration", "start"] = Query(
        default="bytes",
        description="Sıralama ölçütü: bytes | packets | duration | start",
    ),
    limit: int = Query(default=200, ge=1, le=1000, description="En fazla akış sayısı (1-1000)"),
    q: str = Query(default="", description="IP, port, protokol, servis veya alan adı alt metni"),
) -> dict[str, Any]:
    """Zeek conn.log tarzı bağlantı özeti tablosunu döner."""
    return {"ok": True, **sniffer.get_flows(sort=sort, limit=limit, q=q)}


@app.get("/api/rules")
async def get_custom_rules() -> dict[str, Any]:
    """Harici `rules.yaml` özel kurallarının özetini, JA3 engelli sayısını ve hataları döner."""
    return {"ok": True, **sniffer.get_rules_status()}


@app.post("/api/rules/reload")
async def reload_custom_rules() -> dict[str, Any]:
    """Harici `rules.yaml` dosyasını sıcak olarak (thread-safe) yeniden yükler."""
    status = await asyncio.to_thread(sniffer.reload_rules)
    return {"ok": True, **status}


@app.post("/api/history/save")
async def save_history_session() -> JSONResponse:
    """Mevcut oturum özetini manuel olarak SQLite oturum geçmişine kaydeder."""
    raw = sniffer.get_report_data()
    if int(raw["total_packets"]) <= 0:
        return JSONResponse(
            status_code=400,
            content={
                "ok": False,
                "error": "Kaydedilecek yakalanmış paket yok. Önce canlı yakalama başlatın veya bir PCAP dosyası yükleyin.",
            },
        )

    session_id = await asyncio.to_thread(_save_current_session_to_history)
    if session_id is None:
        return JSONResponse(
            status_code=400,
            content={"ok": False, "error": "Oturum kaydedilemedi."},
        )
    record = await asyncio.to_thread(history_db.get_session, session_id)
    return JSONResponse(status_code=200, content={"ok": True, "id": session_id, "session": record})


@app.get("/api/history")
async def list_history_sessions(
    limit: int = Query(default=100, ge=1, le=500, description="Listelenecek en fazla oturum sayısı"),
) -> dict[str, Any]:
    """Kaydedilmiş oturumları en yeniden en eskiye hafif özet olarak listeler."""
    sessions = await asyncio.to_thread(history_db.list_sessions, limit)
    return {"ok": True, "sessions": sessions}


@app.get("/api/history/{session_id}")
async def get_history_session(session_id: int) -> JSONResponse:
    """Seçilen oturumun tam özet kaydını (protokoller, konuşanlar, uyarılar, AI özeti) döner."""
    record = await asyncio.to_thread(history_db.get_session, session_id)
    if record is None:
        return JSONResponse(
            status_code=404,
            content={"ok": False, "error": "Oturum kaydı bulunamadı."},
        )
    return JSONResponse(status_code=200, content={"ok": True, "session": record})


@app.delete("/api/history/{session_id}")
async def delete_history_session(session_id: int) -> JSONResponse:
    """Seçilen oturum kaydını SQLite geçmişinden siler."""
    deleted = await asyncio.to_thread(history_db.delete_session, session_id)
    if not deleted:
        return JSONResponse(
            status_code=404,
            content={"ok": False, "error": "Silinecek oturum kaydı bulunamadı."},
        )
    return JSONResponse(status_code=200, content={"ok": True, "deleted_id": session_id})


@app.post("/api/pcap/upload")
async def upload_pcap(
    request: Request,
    filename: str | None = Query(default=None, description="Yüklenen .pcap / .pcapng dosya adı"),
) -> JSONResponse:
    """
    Çevrimdışı PCAP / PCAPNG dosyasını ham istek gövdesi (application/octet-stream)
    olarak alır, canlı trafikle aynı ayrıştırıcı + IDS motorundan geçirir ve
    bağlı tüm WebSocket istemcilerine anlık görüntüyü yayınlar.
    """
    global _last_ai_analysis

    if sniffer.is_running:
        return JSONResponse(
            status_code=409,
            content={
                "ok": False,
                "error": "Canlı paket yakalama aktifken PCAP dosyası yüklenemez. Lütfen önce yakalamayı durdurun.",
            },
        )
    if sniffer.is_ingesting:
        return JSONResponse(
            status_code=409,
            content={
                "ok": False,
                "error": "Başka bir PCAP dosyası şu anda işleniyor. Lütfen bitmesini bekleyin.",
            },
        )

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_PCAP_BYTES:
                err = too_large_error()
                return JSONResponse(status_code=err.status_code, content={"ok": False, "error": err.message})
        except ValueError:
            pass

    # Gövdeyi parça parça oku; 50 MB sınırı aşılırsa belleği doldurmadan 413 dön
    chunks = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        chunks.extend(chunk)
        if len(chunks) > MAX_PCAP_BYTES:
            err = too_large_error()
            return JSONResponse(status_code=err.status_code, content={"ok": False, "error": err.message})

    try:
        result = await asyncio.to_thread(ingest_capture_bytes, sniffer, bytes(chunks), filename)
    except PcapError as exc:
        return JSONResponse(status_code=exc.status_code, content={"ok": False, "error": exc.message})
    except SnifferStartError as exc:
        return JSONResponse(status_code=exc.status_code, content={"ok": False, "error": exc.message})
    except Exception:
        return JSONResponse(
            status_code=500,
            content={"ok": False, "error": "PCAP dosyası işlenirken beklenmeyen bir hata oluştu."},
        )

    _last_ai_analysis = None
    saved_session_id = await asyncio.to_thread(_save_current_session_to_history, "pcap")
    snapshot = sniffer.get_snapshot(packet_limit=500, alert_limit=200)
    await ws_manager.broadcast_json(
        {
            "type": "reload",
            "ai_configured": ai_analyzer.is_configured(),
            **snapshot,
        }
    )

    return JSONResponse(
        status_code=200,
        content={
            "ok": True,
            "packets_total": result["packets_total"],
            "packets_parsed": result["packets_parsed"],
            "alerts": result["alerts"],
            "source_label": result["source_label"],
            "truncated": result.get("truncated", False),
            "saved_session_id": saved_session_id,
        },
    )


@app.get("/api/pcap/export")
async def export_pcap() -> Response:
    """Mevcut oturumdaki ham Scapy paketlerini .pcap dosyası olarak indirir."""
    raw_packets = sniffer.get_raw_packets()
    try:
        pcap_bytes = await asyncio.to_thread(packets_to_pcap_bytes, raw_packets)
    except PcapError as exc:
        return JSONResponse(status_code=exc.status_code, content={"ok": False, "error": exc.message})

    return Response(
        content=pcap_bytes,
        media_type=PCAP_MEDIA_TYPE,
        headers={"Content-Disposition": f"attachment; filename={export_filename()}"},
    )


@app.get("/api/intel/{ip}")
async def get_ip_intel(ip: str) -> JSONResponse:
    """Tıklanan IP adresi için GeoIP (ip-api.com) ve isteğe bağlı AbuseIPDB itibar bilgisi döner."""
    try:
        data = await threat_intel.lookup(ip)
        return JSONResponse(status_code=200, content=data)
    except ThreatIntelError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content={"ok": False, "code": exc.code, "error": exc.message},
        )
    except Exception:
        return JSONResponse(
            status_code=500,
            content={"ok": False, "code": "INTEL_ERROR", "error": "IP istihbarat sorgusu sırasında beklenmeyen bir hata oluştu."},
        )


@app.get("/api/rdns/{ip}")
async def get_reverse_dns(ip: str) -> JSONResponse:
    """Talep üzerine (on-demand) genel IP adresi için ters DNS (PTR) sorgusu yapar."""
    try:
        data = await threat_intel.reverse_dns(ip)
        if data.get("hostname"):
            sniffer.set_hostname(data["ip"], data["hostname"], source="rdns")
        return JSONResponse(status_code=200, content=data)
    except ThreatIntelError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content={"ok": False, "code": exc.code, "error": exc.message},
        )
    except Exception:
        return JSONResponse(
            status_code=500,
            content={"ok": False, "code": "RDNS_ERROR", "error": "Ters DNS sorgusu sırasında beklenmeyen bir hata oluştu."},
        )


@app.get("/api/report")
async def export_report(
    format: str = Query(default="json", description="Rapor biçimi: json | csv | md"),
) -> Response:
    """Mevcut oturumun özet raporunu JSON, CSV veya Markdown dosyası olarak indirir."""
    fmt = (format or "").strip().lower()
    if fmt not in ("json", "csv", "md"):
        return JSONResponse(
            status_code=400,
            content={
                "ok": False,
                "error": "Geçersiz rapor biçimi. Desteklenen biçimler: json, csv, md.",
            },
        )

    report = _build_session_report()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    if fmt == "json":
        content = json.dumps(report, ensure_ascii=False, indent=2)
        return Response(
            content=content.encode("utf-8"),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=ai-packet-detective-report-{stamp}.json"},
        )

    if fmt == "csv":
        content = _render_report_csv(report)
        return Response(
            content=content.encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=ai-packet-detective-report-{stamp}.csv"},
        )

    content = _render_report_markdown(report)
    return Response(
        content=content.encode("utf-8"),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=ai-packet-detective-report-{stamp}.md"},
    )


@app.post("/api/ai/chat")
async def ai_chat(payload: AIChatRequest) -> dict[str, Any]:
    """
    Kullanıcının sorusunu + hafızadaki son 500 paketin istatistiksel özetini
    seçilen sağlayıcıya (Gemini veya yerel Ollama) gönderir.
    """
    summary = sniffer.get_traffic_summary()
    history_dicts = [m.model_dump() for m in payload.history]
    result = await ai_analyzer.chat(
        question=payload.question,
        traffic_summary=summary,
        history=history_dicts,
        mode=payload.mode,
        provider=payload.provider,
    )
    _record_last_ai_analysis(result, mode=payload.mode, provider=payload.provider, kind="chat")
    return result


@app.post("/api/ai/explain-packet")
async def ai_explain_packet(payload: AIExplainPacketRequest) -> dict[str, Any]:
    """Seçilen tekil paketi (ve varsa tetiklediği uyarıyı) seçilen AI sağlayıcısı ile açıklar."""
    result = await ai_analyzer.explain_packet(
        packet=payload.packet,
        alert=payload.alert,
        mode=payload.mode,
        provider=payload.provider,
    )
    _record_last_ai_analysis(result, mode=payload.mode, provider=payload.provider, kind="explain-packet")
    return result


# ---------------------------------------------------------------------------
# Canlı Paket & Uyarı Akışı WebSocket Uç Noktası
# ---------------------------------------------------------------------------
@app.websocket("/ws/packets")
async def packets_websocket(websocket: WebSocket) -> None:
    """
    Tarayıcıya yakalanan her paketi ve tetiklenen güvenlik uyarılarını
    gerçek zamanlı (push) olarak iletir.
    """
    await ws_manager.connect(websocket)
    try:
        # Yeni bağlanan istemciye mevcut tamponun anlık görüntüsünü gönder
        snapshot = sniffer.get_snapshot()
        await websocket.send_json(
            {
                "type": "init",
                "ai_configured": ai_analyzer.is_configured(),
                **snapshot,
            }
        )

        # Bağlantıyı canlı tut; istemci ping gönderirse pong dön
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
