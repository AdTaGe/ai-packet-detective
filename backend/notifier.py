"""
İsteğe Bağlı Webhook Güvenlik Uyarısı Bildirici (Discord / Slack / Genel JSON).

Ortam değişkeni `ALERT_WEBHOOK_URL` tanımlıysa yalnızca Yüksek (`high`) ve Kritik
(`critical`) önem derecesindeki canlı IDS uyarılarını yapılandırılmış webhook
uç noktasına arka planda (bloklamadan) gönderir.

Güvenlik & Hız Sınırı Notları:
    - Yalnızca `http://` ve `https://` şemaları kabul edilir.
    - Webhook URL'si asla loglara yazdırılmaz (yalnızca maskelenmiş şema + alan adı).
    - Hız sınırlama:
        * (kural, kaynak IP) başına 300 saniye bastırma (cooldown)
        * Genel üst sınır: dakikada en fazla 10 mesaj (fazlası kuyruğa alınmadan düşürülür)
    - Çevrimdışı PCAP yüklemelerinden gelen uyarılar varsayılan olarak gönderilmez
      (`NOTIFY_OFFLINE_ALERTS = False`), böylece toplu analizde uyarı fırtınası oluşmaz.
    - Gönderim hataları yakalanır, WARNING seviyesinde loglanır ve asla istisna yükseltmez.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from typing import Any, Callable

logger = logging.getLogger(__name__)

# Çevrimdışı PCAP analizinde tetiklenen uyarıları varsayılan olarak webhook'a gönderme
NOTIFY_OFFLINE_ALERTS: bool = False

ELIGIBLE_SEVERITIES: frozenset[str] = frozenset({"high", "critical"})
DEFAULT_COOLDOWN_SECONDS: float = 300.0
DEFAULT_GLOBAL_LIMIT: int = 10
DEFAULT_GLOBAL_WINDOW_SECONDS: float = 60.0
DEFAULT_TIMEOUT_SECONDS: float = 5.0


def mask_webhook_url(url: str) -> str:
    """Log kayıtlarında gizli token sızdırmamak için webhook URL'sini maskeler."""
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or "unknown-host"
        port_part = f":{parsed.port}" if parsed.port else ""
        scheme = parsed.scheme or "https"
        return f"{scheme}://{host}{port_part}/***"
    except Exception:
        return "***"


def detect_webhook_format(url: str) -> str:
    """Webhook adresinden hedef biçimi ('discord', 'slack' veya 'generic') saptar."""
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()

    if (host == "discord.com" or host.endswith(".discord.com")) and "/api/webhooks" in path:
        return "discord"
    if host == "discordapp.com" or host.endswith(".discordapp.com"):
        return "discord"
    if host == "hooks.slack.com":
        return "slack"
    return "generic"


def _format_alert_text(alert: dict[str, Any]) -> str:
    """Discord ve Slack için okunabilir tek mesaj metni oluşturur."""
    severity = str(alert.get("severity") or "high").upper()
    title = str(alert.get("title") or "IDS Güvenlik Uyarısı")
    src_ip = str(alert.get("src_ip") or "-")
    dst_ip = str(alert.get("dst_ip") or "-")
    protocol = str(alert.get("protocol") or "-")
    rule_id = str(alert.get("rule_id") or "-")
    timestamp = str(alert.get("timestamp") or "-")
    description = str(alert.get("description") or "")

    lines = [
        f"[{severity}] {title}",
        f"Akış: {src_ip} -> {dst_ip} ({protocol}) | Kural: {rule_id} | Zaman: {timestamp}",
    ]
    if description:
        lines.append(description)
    return "\n".join(lines)


def build_payload(alert: dict[str, Any], fmt: str) -> dict[str, Any]:
    """Hedef webhook biçimine uygun JSON gövdesi üretir."""
    if fmt == "discord":
        return {
            "username": "AI Packet Detective",
            "content": _format_alert_text(alert),
        }
    if fmt == "slack":
        return {
            "text": _format_alert_text(alert),
        }
    return {
        "source": "ai-packet-detective",
        "alert": dict(alert),
    }


class WebhookNotifier:
    """Hız sınırlı, arka planda çalışan, isteğe bağlı IDS webhook bildiricisi."""

    def __init__(
        self,
        webhook_url: str | None = None,
        *,
        cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
        global_limit: int = DEFAULT_GLOBAL_LIMIT,
        global_window_seconds: float = DEFAULT_GLOBAL_WINDOW_SECONDS,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        raw_url = (
            os.environ.get("ALERT_WEBHOOK_URL", "")
            if webhook_url is None
            else str(webhook_url)
        ).strip()

        self._url: str = ""
        self._masked_url: str = ""
        self._format: str = "generic"
        self._enabled: bool = False

        self._cooldown_seconds = float(cooldown_seconds)
        self._global_limit = int(global_limit)
        self._global_window_seconds = float(global_window_seconds)
        self._timeout_seconds = float(timeout_seconds)
        self._clock = clock

        self._lock = threading.Lock()
        self._cooldowns: dict[tuple[str, str], float] = {}
        self._global_timestamps: deque[float] = deque()

        if not raw_url:
            logger.info("Webhook uyarı bildirimi devre dışı (ALERT_WEBHOOK_URL tanımlı değil).")
            return

        parsed = urllib.parse.urlparse(raw_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            logger.warning(
                "ALERT_WEBHOOK_URL geçersiz (yalnızca http:// veya https:// desteklenir); "
                "webhook bildirimleri devre dışı bırakıldı."
            )
            return

        self._url = raw_url
        self._masked_url = mask_webhook_url(raw_url)
        self._format = detect_webhook_format(raw_url)
        self._enabled = True
        logger.info(
            "Webhook uyarı bildirimi etkinleştirildi (%s, biçim=%s).",
            self._masked_url,
            self._format,
        )

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def webhook_format(self) -> str:
        return self._format

    @property
    def masked_url(self) -> str:
        return self._masked_url

    def _try_acquire(self, alert: dict[str, Any]) -> bool:
        """
        Uyarının önem derecesini, (kural, kaynak IP) soğuma süresini ve genel
        dakikalık üst sınırı kontrol eder. Gönderime uygunsa sayaçları günceller.
        """
        if not self._enabled or not isinstance(alert, dict):
            return False

        severity = str(alert.get("severity") or "").strip().lower()
        if severity not in ELIGIBLE_SEVERITIES:
            return False

        rule_id = str(alert.get("rule_id") or alert.get("title") or "unknown")
        src_ip = str(alert.get("src_ip") or "-")
        key = (rule_id, src_ip)

        with self._lock:
            now = self._clock()

            # 1) (kural, kaynak IP) başına soğuma süresi (varsayılan 300 sn)
            last_sent = self._cooldowns.get(key)
            if last_sent is not None and (now - last_sent) < self._cooldown_seconds:
                return False

            # 2) Genel dakikalık üst sınır (varsayılan 10 mesaj / 60 sn); fazlası düşürülür
            window_cutoff = now - self._global_window_seconds
            while self._global_timestamps and self._global_timestamps[0] <= window_cutoff:
                self._global_timestamps.popleft()

            if len(self._global_timestamps) >= self._global_limit:
                return False

            # Kabul edildi: zaman damgalarını kaydet
            self._cooldowns[key] = now
            self._global_timestamps.append(now)

            # Bellek büyümesini önlemek için eski soğuma kayıtlarını buda
            if len(self._cooldowns) > 2000:
                stale_cutoff = now - (self._cooldown_seconds * 2.0)
                stale_keys = [k for k, ts in self._cooldowns.items() if ts < stale_cutoff]
                for stale_key in stale_keys:
                    self._cooldowns.pop(stale_key, None)

            return True

    def _post_payload(self, payload: dict[str, Any]) -> bool:
        """JSON yükünü 5 sn zaman aşımıyla webhook uç noktasına gönderir; hata fırlatmaz."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            self._url,
            data=body,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "User-Agent": "AI-Packet-Detective/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_seconds) as resp:
                status = getattr(resp, "status", 200)
                if status >= 400:
                    logger.warning(
                        "Webhook isteği başarısız durum kodu döndü (%s, HTTP %s).",
                        self._masked_url,
                        status,
                    )
                    return False
                return True
        except Exception as exc:
            # URL'yi asla loglama; yalnızca maskelenmiş hedef ve hata türünü yaz
            code = getattr(exc, "code", None)
            detail = f"HTTP {code}" if code is not None else type(exc).__name__
            logger.warning(
                "Webhook bildirimi gönderilemedi (%s): %s",
                self._masked_url,
                detail,
            )
            return False

    def notify_sync(self, alert: dict[str, Any], *, offline: bool = False) -> bool:
        """Senkron gönderim (testler veya bloklamanın kabul edilebilir olduğu durumlar için)."""
        if offline and not NOTIFY_OFFLINE_ALERTS:
            return False
        if not self._try_acquire(alert):
            return False
        payload = build_payload(alert, self._format)
        return self._post_payload(payload)

    async def notify_async(self, alert: dict[str, Any], *, offline: bool = False) -> bool:
        """Asenkron olay döngüsünü bloklamadan `asyncio.to_thread` ile gönderir."""
        if offline and not NOTIFY_OFFLINE_ALERTS:
            return False
        if not self._try_acquire(alert):
            return False
        payload = build_payload(alert, self._format)
        return await asyncio.to_thread(self._post_payload, payload)

    def notify(self, alert: dict[str, Any], *, offline: bool = False) -> bool:
        """
        Uyarının gönderime uygun olduğunu doğrular ve HTTP isteğini ayrı bir daemon
        thread üzerinde başlatır (yakalama döngüsünü asla bloklamaz).
        """
        if offline and not NOTIFY_OFFLINE_ALERTS:
            return False
        if not self._try_acquire(alert):
            return False
        payload = build_payload(alert, self._format)
        thread = threading.Thread(
            target=self._post_payload,
            args=(payload,),
            name="ai-packet-detective-webhook",
            daemon=True,
        )
        thread.start()
        return True
