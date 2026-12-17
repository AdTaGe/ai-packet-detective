"""
IP Tehdit İstihbaratı (Threat Intel) ve GeoIP Sorgulama Modülü.

Siber Güvenlik ve Gizlilik Notu:
    - Sorgular yalnızca kullanıcı arayüzde bir dış IP'ye tıkladığında (on-demand)
      yapılır; trafik akışı sırasında arka planda otomatik dış istek atılmaz.
    - Özel (RFC 1918), loopback, link-local, multicast, rezerve ve dokümantasyon
      (RFC 5737) IP adresleri dış servise ASLA gönderilmez; doğrudan yerel olarak
      `scope: "private"` döner.
    - GeoIP için ücretsiz ip-api.com servisi (yalnızca HTTP, ~45 istek/dk) ve
      isteğe bağlı itibar kontrolü için AbuseIPDB v2 API (`ABUSEIPDB_API_KEY`)
      kullanılır. API anahtarı hiçbir zaman loglanmaz.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from typing import Any

from backend.parser import sanitize_hostname

logger = logging.getLogger(__name__)

GEOIP_ENDPOINT = "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,isp,org,as,query"
ABUSEIPDB_ENDPOINT = "https://api.abuseipdb.com/api/v2/check"
REQUEST_TIMEOUT_SECONDS = 5.0
CACHE_TTL_SECONDS = 3600.0  # 1 saat
CACHE_MAX_ENTRIES = 512
RDNS_TIMEOUT_SECONDS = 2.0
RDNS_CACHE_TTL_SECONDS = 3600.0  # 1 saat
RDNS_CACHE_MAX_ENTRIES = 1024

# RFC 5737 dokümantasyon ağları ve RFC 6598 CGNAT (Python sürümleri arası tutarlılık için açık liste)
_DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

_PLACEHOLDER_KEYS = {
    "",
    "your_abuseipdb_api_key_here",
    "buraya_anahtari_girin",
    "changeme",
}


class ThreatIntelError(Exception):
    """Geçersiz IP veya dış servis hatası (HTTP durum kodu + güvenli Türkçe mesaj)."""

    def __init__(self, message: str, status_code: int = 400, code: str = "INTEL_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


class ThreatIntelService:
    """TTL önbellekli, stdlib urllib tabanlı IP GeoIP + AbuseIPDB sorgu servisi."""

    def __init__(
        self,
        ttl_seconds: float = CACHE_TTL_SECONDS,
        max_entries: int = CACHE_MAX_ENTRIES,
        timeout_seconds: float = REQUEST_TIMEOUT_SECONDS,
    ) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._timeout = timeout_seconds
        self._lock = threading.Lock()
        # (canonical_ip, has_abuse_key) -> (expires_at, payload_dict)
        self._cache: OrderedDict[tuple[str, bool], tuple[float, dict[str, Any]]] = OrderedDict()
        # canonical_ip -> (expires_at, hostname | None) ters DNS (PTR) önbelleği
        self._rdns_cache: OrderedDict[str, tuple[float, str | None]] = OrderedDict()

    @staticmethod
    def _get_abuseipdb_key() -> str:
        """Ortam değişkeninden geçerli ABUSEIPDB_API_KEY değerini okur (asla loglanmaz)."""
        raw = (os.getenv("ABUSEIPDB_API_KEY") or "").strip().strip('"').strip("'")
        if raw.lower() in _PLACEHOLDER_KEYS:
            return ""
        return raw

    @staticmethod
    def _classify_non_public(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
        """
        IP genel (public) değilse açıklayıcı Türkçe kapsam etiketi döner;
        genel internet IP'si ise None döner.
        """
        if addr.is_loopback:
            return "Loopback (Yerel Geri Dönüş)"
        if addr.is_link_local:
            return "Bağlantı Yerel (Link-Local)"
        if addr.is_multicast:
            return "Multicast (Çoklu Yayın)"
        if addr.is_unspecified:
            return "Belirtilmemiş Adres (Unspecified)"
        if any(addr in net for net in _DOC_NETWORKS):
            return "Dokümantasyon / Test Ağı (RFC 5737 / RFC 3849)"
        if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK:
            return "Taşıyıcı Düzeyi NAT (CGNAT / RFC 6598)"
        if addr.is_private:
            return "Özel Yerel Ağ (Private)"
        if addr.is_reserved or not addr.is_global:
            return "Rezerve / Genel Olmayan Aralık"
        return None

    def _cache_get(self, key: tuple[str, bool]) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            expires_at, data = entry
            if now >= expires_at:
                self._cache.pop(key, None)
                return None
            self._cache.move_to_end(key)
            return dict(data)

    def _cache_set(self, key: tuple[str, bool], data: dict[str, Any]) -> None:
        expires_at = time.monotonic() + self._ttl
        with self._lock:
            self._cache[key] = (expires_at, dict(data))
            self._cache.move_to_end(key)
            while len(self._cache) > self._max_entries:
                self._cache.popitem(last=False)

    def clear_cache(self) -> None:
        """Bellek önbelleğini temizler (test veya oturum sıfırlama için)."""
        with self._lock:
            self._cache.clear()
            self._rdns_cache.clear()

    def _rdns_cache_get(self, canonical_ip: str) -> tuple[bool, str | None]:
        """Ters DNS önbelleğinden (bulundu_mu, hostname) döner; süresi dolduysa siler."""
        now = time.monotonic()
        with self._lock:
            entry = self._rdns_cache.get(canonical_ip)
            if entry is None:
                return False, None
            expires_at, hostname = entry
            if now >= expires_at:
                self._rdns_cache.pop(canonical_ip, None)
                return False, None
            self._rdns_cache.move_to_end(canonical_ip)
            return True, hostname

    def _rdns_cache_set(self, canonical_ip: str, hostname: str | None) -> None:
        """Ters DNS sonucunu (başarısız/None dahil) 1 saatlik LRU önbelleğe yazar."""
        expires_at = time.monotonic() + RDNS_CACHE_TTL_SECONDS
        with self._lock:
            self._rdns_cache[canonical_ip] = (expires_at, hostname)
            self._rdns_cache.move_to_end(canonical_ip)
            while len(self._rdns_cache) > RDNS_CACHE_MAX_ENTRIES:
                self._rdns_cache.popitem(last=False)

    async def reverse_dns(self, raw_ip: str) -> dict[str, Any]:
        """
        Yalnızca talep üzerine (on-demand) ters DNS (PTR) sorgusu yapar.
        Özel, loopback, dokümantasyon ve genel olmayan IP'lerde hiçbir ağ çağrısı yapmaz.
        """
        cleaned = (raw_ip or "").strip()
        try:
            addr = ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ThreatIntelError("Geçersiz IP adresi biçimi.", status_code=400, code="INVALID_IP") from exc

        canonical_ip = str(addr)

        # Özel / dokümantasyon / loopback / genel olmayan IP'lerde PTR sorgusu atma
        if self._classify_non_public(addr) is not None:
            return {
                "ok": True,
                "ip": canonical_ip,
                "hostname": None,
                "source": None,
                "cached": False,
            }

        found, cached_host = self._rdns_cache_get(canonical_ip)
        if found:
            return {
                "ok": True,
                "ip": canonical_ip,
                "hostname": cached_host,
                "source": "rdns" if cached_host else None,
                "cached": True,
            }

        hostname: str | None = None
        try:
            res = await asyncio.wait_for(
                asyncio.to_thread(socket.gethostbyaddr, canonical_ip),
                timeout=RDNS_TIMEOUT_SECONDS,
            )
            if res and isinstance(res, tuple) and res[0]:
                hostname = sanitize_hostname(str(res[0]), strip_trailing_dot=True)
        except (socket.herror, socket.gaierror, TimeoutError, asyncio.TimeoutError, OSError):
            hostname = None

        self._rdns_cache_set(canonical_ip, hostname)
        return {
            "ok": True,
            "ip": canonical_ip,
            "hostname": hostname,
            "source": "rdns" if hostname else None,
            "cached": False,
        }

    def _query_geoip(self, canonical_ip: str) -> dict[str, Any]:
        """ip-api.com üzerinden GeoIP ve ISP/ASN bilgisi sorgular."""
        url = GEOIP_ENDPOINT.format(ip=urllib.parse.quote(canonical_ip, safe=""))
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Accept": "application/json",
                "User-Agent": "ai-packet-detective/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            logger.warning("GeoIP HTTP hatası (ip=%s, status=%s)", canonical_ip, exc.code)
            if exc.code == 429:
                raise ThreatIntelError(
                    "GeoIP sorgu hız sınırına (ip-api.com ~45 istek/dk) ulaşıldı. "
                    "Lütfen bir süre bekleyip tekrar deneyin.",
                    status_code=429,
                    code="RATE_LIMIT",
                ) from exc
            raise ThreatIntelError(
                "GeoIP servisi şu anda yanıt veremiyor. Lütfen daha sonra tekrar deneyin.",
                status_code=502,
                code="GEOIP_HTTP_ERROR",
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            logger.warning("GeoIP bağlantı/zaman aşımı hatası (ip=%s): %s", canonical_ip, type(exc).__name__)
            raise ThreatIntelError(
                "GeoIP servisine ulaşılamadı veya istek zaman aşımına uğradı. "
                "İnternet bağlantınızı kontrol edin.",
                status_code=504,
                code="GEOIP_UNAVAILABLE",
            ) from exc

        try:
            data = json.loads(raw)
        except ValueError as exc:
            logger.warning("GeoIP JSON ayrıştırma hatası (ip=%s)", canonical_ip)
            raise ThreatIntelError(
                "GeoIP servisinden beklenmeyen bir yanıt alındı.",
                status_code=502,
                code="GEOIP_BAD_RESPONSE",
            ) from exc

        if not isinstance(data, dict) or data.get("status") != "success":
            api_msg = str(data.get("message") or "").lower() if isinstance(data, dict) else ""
            logger.info("GeoIP başarısız yanıt (ip=%s, message=%s)", canonical_ip, api_msg)
            if "private" in api_msg or "reserved" in api_msg:
                return {"_private_fallback": True}
            raise ThreatIntelError(
                "Bu IP adresi için GeoIP bilgisi bulunamadı.",
                status_code=404,
                code="GEOIP_NOT_FOUND",
            )

        return data

    def _query_abuseipdb(self, canonical_ip: str, api_key: str) -> tuple[dict[str, Any] | None, str | None]:
        """
        AbuseIPDB v2 itibar kontrolü. Hata durumunda istisna fırlatmaz;
        `(None, türkçe_not)` döner ki GeoIP yanıtı bozulmasın.
        """
        query = urllib.parse.urlencode({"ipAddress": canonical_ip, "maxAgeInDays": "90"})
        req = urllib.request.Request(
            f"{ABUSEIPDB_ENDPOINT}?{query}",
            method="GET",
            headers={
                "Key": api_key,
                "Accept": "application/json",
                "User-Agent": "ai-packet-detective/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            # API anahtarını ASLA loglama
            logger.warning("AbuseIPDB HTTP hatası (ip=%s, status=%s)", canonical_ip, exc.code)
            if exc.code in (401, 403):
                return None, "AbuseIPDB API anahtarı geçersiz veya yetkisiz."
            if exc.code == 429:
                return None, "AbuseIPDB günlük sorgu sınırına ulaşıldı."
            return None, "AbuseIPDB servisinden yanıt alınamadı."
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            logger.warning("AbuseIPDB bağlantı hatası (ip=%s): %s", canonical_ip, type(exc).__name__)
            return None, "AbuseIPDB servisine ulaşılamadı veya zaman aşımına uğradı."

        try:
            payload = json.loads(raw)
            info = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(info, dict):
                return None, "AbuseIPDB yanıtı okunamadı."
            return (
                {
                    "abuseConfidenceScore": info.get("abuseConfidenceScore"),
                    "totalReports": info.get("totalReports"),
                    "usageType": info.get("usageType") or "",
                    "lastReportedAt": info.get("lastReportedAt"),
                },
                None,
            )
        except ValueError:
            logger.warning("AbuseIPDB JSON ayrıştırma hatası (ip=%s)", canonical_ip)
            return None, "AbuseIPDB yanıtı ayrıştırılamadı."

    def lookup_sync(self, raw_ip: str) -> dict[str, Any]:
        """Senkron IP doğrulama + önbellek + GeoIP + opsiyonel AbuseIPDB sorgusu."""
        cleaned = (raw_ip or "").strip()
        try:
            addr = ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ThreatIntelError("Geçersiz IP adresi biçimi.", status_code=400, code="INVALID_IP") from exc

        canonical_ip = str(addr)

        # Özel / yerel / rezerve / dokümantasyon IP'leri için dışarıya ASLA istek atma
        non_public_label = self._classify_non_public(addr)
        if non_public_label is not None:
            return {
                "ok": True,
                "ip": canonical_ip,
                "scope": "private",
                "scope_label": non_public_label,
                "note": "Bu IP adresi yerel/özel veya rezerve aralıkta olduğu için dış sorgu yapılmadı.",
                "country": "",
                "countryCode": "",
                "regionName": "",
                "city": "",
                "isp": "",
                "org": "",
                "as": "",
                "reputation": None,
                "reputation_note": None,
                "cached": False,
            }

        abuse_key = self._get_abuseipdb_key()
        cache_key = (canonical_ip, bool(abuse_key))
        cached = self._cache_get(cache_key)
        if cached is not None:
            cached["cached"] = True
            return cached

        geo = self._query_geoip(canonical_ip)
        if geo.get("_private_fallback"):
            return {
                "ok": True,
                "ip": canonical_ip,
                "scope": "private",
                "scope_label": "Özel / Rezerve Aralık",
                "note": "Bu IP adresi genel internete yönlendirilebilir bir aralıkta değil.",
                "country": "",
                "countryCode": "",
                "regionName": "",
                "city": "",
                "isp": "",
                "org": "",
                "as": "",
                "reputation": None,
                "reputation_note": None,
                "cached": False,
            }

        if abuse_key:
            reputation, rep_note = self._query_abuseipdb(canonical_ip, abuse_key)
        else:
            reputation = None
            rep_note = "AbuseIPDB anahtarı tanımlı değil"

        result: dict[str, Any] = {
            "ok": True,
            "ip": canonical_ip,
            "scope": "public",
            "country": geo.get("country") or "",
            "countryCode": geo.get("countryCode") or "",
            "regionName": geo.get("regionName") or "",
            "city": geo.get("city") or "",
            "isp": geo.get("isp") or "",
            "org": geo.get("org") or "",
            "as": geo.get("as") or "",
            "reputation": reputation,
            "reputation_note": rep_note,
            "cached": False,
        }
        self._cache_set(cache_key, result)
        return result

    async def lookup(self, raw_ip: str) -> dict[str, Any]:
        """Asenkron FastAPI uç noktaları için thread pool sarmalayıcısı."""
        return await asyncio.to_thread(self.lookup_sync, raw_ip)
