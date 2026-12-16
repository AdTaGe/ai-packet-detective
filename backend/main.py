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
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# Proje kök dizinini __file__ bazlı hesapla (nereden çalıştırılırsa çalışsın doğru yolu bulur)
BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

# .env dosyasını proje kökünden yükle (GEMINI_API_KEY vb.)
load_dotenv(dotenv_path=BASE_DIR / ".env")

from backend.ai_analyzer import AIAnalyzer  # noqa: E402
from backend.sniffer import PacketSniffer, SnifferStartError  # noqa: E402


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


class AIExplainPacketRequest(BaseModel):
    packet: dict[str, Any] = Field(..., description="Açıklanacak ağ paketi nesnesi")
    alert: dict[str, Any] | None = Field(default=None, description="Varsa ilişkili güvenlik uyarısı")
    mode: Literal["soc", "egitim"] = Field(
        default="soc",
        description="Analiz modu: 'soc' (kısa uzman triyaj) veya 'egitim' (öğretici anlatım)",
    )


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
    return {
        "ok": True,
        "interfaces": interfaces,
        "is_running": sniffer.is_running,
        "active_interface": sniffer.active_interface,
        "active_interface_label": sniffer.active_interface_label,
        "ai_configured": ai_analyzer.is_configured(),
    }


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


@app.post("/api/sniffer/stop")
async def stop_sniffer() -> dict[str, Any]:
    """Aktif paket yakalamayı güvenli şekilde durdurur."""
    result = await asyncio.to_thread(sniffer.stop)
    return {"ok": True, **result}


@app.post("/api/sniffer/clear")
async def clear_sniffer_data() -> dict[str, Any]:
    """Backend ring buffer'ını, alarmları ve sayaçları sıfırlar."""
    sniffer.clear()
    await ws_manager.broadcast_json({"type": "cleared"})
    return {"ok": True, "message": "Trafik kayıtları ve güvenlik uyarıları temizlendi."}


@app.get("/api/stats")
async def get_stats() -> dict[str, Any]:
    """Güncel trafik özet istatistiklerini döner."""
    return {"ok": True, "summary": sniffer.get_traffic_summary()}


@app.post("/api/ai/chat")
async def ai_chat(payload: AIChatRequest) -> dict[str, Any]:
    """
    Kullanıcının sorusunu + hafızadaki son 500 paketin istatistiksel özetini
    Gemini modeline (gemini-2.5-pro, yoğunlukta 2.5-flash ve yedekler) gönderir. API anahtarı eksikse veya 429 alınırsa
    uygulama çökmeden anlaşılır Türkçe hata döner.
    """
    summary = sniffer.get_traffic_summary()
    history_dicts = [m.model_dump() for m in payload.history]
    return await ai_analyzer.chat(
        question=payload.question,
        traffic_summary=summary,
        history=history_dicts,
        mode=payload.mode,
    )


@app.post("/api/ai/explain-packet")
async def ai_explain_packet(payload: AIExplainPacketRequest) -> dict[str, Any]:
    """Seçilen tekil paketi (ve varsa tetiklediği uyarıyı) Gemini ile açıklar."""
    return await ai_analyzer.explain_packet(
        packet=payload.packet,
        alert=payload.alert,
        mode=payload.mode,
    )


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
