"""
HTTP/1.x Dosya Çıkarıcı (File Carver) ve SHA-256 Özetleyici.

Bilgisayar Ağları ve Adli Bilişim Notu:
    Şifresiz HTTP/1.x trafiğindeki sunucu yanıt gövdeleri, TCP sıra numaralarına
    (sequence number) göre yeniden birleştirilir; `Content-Length`,
    `Transfer-Encoding: chunked` ve bağlantı kapanışı (FIN/RST) biçimleri çözülür.
    `Content-Encoding: gzip/deflate` yanıtları zip-bombasına karşı sınırlı döngüyle
    açılır, sihirli baytlarla (magic bytes) gerçek MIME türü saptanır ve SHA-256
    özeti hesaplanarak `<output_dir>/<id>.bin` olarak diske yazılır.

Güvenlik Notu:
    - Paket içinden gelen dosya adları, yollar veya URL'ler ASLA dosya sistemi
      yolu oluşturmak için kullanılmaz; her dosya rastgele 16 hex kimlikle
      (`<id>.bin`) kaydedilir.
    - Çıkarılan dosyalar güvenilmez kabul edilir; oturum temizlendiğinde veya
      yeni PCAP yüklendiğinde oturumun `*.bin` dosyaları silinir.
"""

from __future__ import annotations

import hashlib
import math
import re
import secrets
import threading
import time
import urllib.parse
import zlib
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from backend.parser import _transport_payload_bytes

try:
    from scapy.all import IP, TCP, IPv6  # type: ignore[import-untyped]

    _SCAPY_OK = True
except Exception:  # pragma: no cover
    IP = TCP = IPv6 = None
    _SCAPY_OK = False

# =============================================================================
# Sınır Sabitleri
# =============================================================================
MAX_FILE_BYTES: int = 20 * 1024 * 1024        # Dosya başına en fazla 20 MB
MAX_HEADER_BYTES: int = 16 * 1024             # HTTP başlık bloğu üst sınırı 16 KB
MAX_TRACKED_CONNECTIONS: int = 64             # Aynı anda izlenen en fazla TCP akışı
CONNECTION_IDLE_TIMEOUT: float = 120.0        # Akış zaman aşımı (yakalama zamanına göre 120 sn)
MAX_CARVED_FILES: int = 500                   # Oturum başına en fazla çıkarılan dosya
MAX_TOTAL_BYTES: int = 500 * 1024 * 1024      # Oturum başına diskte toplam en fazla 500 MB
PRESTART_PENDING_BYTES: int = 64 * 1024       # Başı görülmemiş akışta bekletilen en fazla bayt

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_EXTRACTED_DIR = BASE_DIR / "data" / "extracted"

_HTTP_METHODS: frozenset[bytes] = frozenset(
    {b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE"}
)
_HTTP_REQ_PREFIXES: tuple[bytes, ...] = tuple(m + b" " for m in _HTTP_METHODS)
_VALID_MIME_RE = re.compile(r"^[a-z0-9!#$&^_.+-]{1,64}/[a-z0-9!#$&^_.+-]{1,64}$")
_SAFE_FILENAME_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]")
_CD_FILENAME_STAR_RE = re.compile(r"filename\*\s*=\s*(?:[^']*''|\")?([^;\r\n\"]+)", re.IGNORECASE)
_CD_FILENAME_RE = re.compile(r'filename\s*=\s*(?:"([^"\r\n]*)"|([^;\r\n]+))', re.IGNORECASE)
_FILE_ID_RE = re.compile(r"^[0-9a-f]{16}$")

# Sihirli bayt (magic bytes) imzaları — Content-Type başlığından önce değerlendirilir
_MAGIC_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"PK\x05\x06", "application/zip"),
    (b"PK\x07\x08", "application/zip"),
    (b"\x1f\x8b", "application/gzip"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
    (b"Rar!\x1a\x07\x01\x00", "application/vnd.rar"),
    (b"Rar!\x1a\x07\x00", "application/vnd.rar"),
    (b"\x7fELF", "application/x-elf"),
    (b"MZ", "application/vnd.microsoft.portable-executable"),
)

_MIME_EXTENSIONS: dict[str, str] = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/gif": ".gif",
    "image/webp": ".webp",
    "image/svg+xml": ".svg",
    "application/pdf": ".pdf",
    "application/zip": ".zip",
    "application/gzip": ".gz",
    "application/x-7z-compressed": ".7z",
    "application/vnd.rar": ".rar",
    "application/vnd.microsoft.portable-executable": ".exe",
    "application/x-elf": ".elf",
    "text/html": ".html",
    "text/plain": ".txt",
    "text/css": ".css",
    "text/javascript": ".js",
    "application/javascript": ".js",
    "application/json": ".json",
    "application/xml": ".xml",
    "text/xml": ".xml",
    "application/octet-stream": ".bin",
}


def is_valid_file_id(file_id: str) -> bool:
    """Dosya kimliğinin tam 16 küçük onaltılık karakter olduğunu doğrular."""
    return bool(isinstance(file_id, str) and _FILE_ID_RE.match(file_id))


def _seq_diff(a: int, b: int) -> int:
    """32-bit TCP sıra numarası farkı (a - b), sarma (wraparound) uyumlu."""
    return ((a - b + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def _sanitize_text(value: str, max_len: int) -> str:
    """Kontrol karakterlerini temizler ve metni belirtilen uzunluğa kısaltır."""
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in (value or ""))
    return " ".join(cleaned.split())[:max_len]


def _detect_mime(data: bytes, content_type_header: str) -> str:
    """
    Önce sihirli baytlara (magic bytes), ardından doğrulanmış Content-Type başlığına,
    son olarak yazdırılabilir metin oranına göre MIME türünü belirler.
    """
    for sig, mime in _MAGIC_SIGNATURES:
        if data.startswith(sig):
            return mime

    if content_type_header:
        media_type = content_type_header.split(";", 1)[0].strip().lower()
        if _VALID_MIME_RE.match(media_type):
            return media_type

    sample = data[:4096]
    if sample:
        printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
        if printable / len(sample) >= 0.85:
            return "text/plain"

    return "application/octet-stream"


def _sanitize_filename(raw_name: str | None, mime: str) -> str:
    """
    Content-Disposition veya URI'den gelen dosya adını percent-decode eder,
    tüm yol bileşenlerini atar, [A-Za-z0-9._-] ile sınırlar ve eksik uzantıyı ekler.
    """
    candidate = ""
    if raw_name:
        decoded = urllib.parse.unquote(raw_name)
        # Hem Unix '/' hem Windows '\\' ayırıcılarına karşı yalnızca son bileşeni al
        parts = [p for p in re.split(r"[/\\]+", decoded) if p and p not in (".", "..")]
        if parts:
            candidate = parts[-1]

    candidate = _SAFE_FILENAME_CHAR_RE.sub("_", candidate).lstrip(".")
    # Yalnızca alt çizgi/nokta kaldıysa varsayılana düş
    if not candidate or not any(ch.isalnum() for ch in candidate):
        candidate = "file"

    # Uzantı yoksa MIME türüne göre güvenli bir uzantı ekle
    ext = _MIME_EXTENSIONS.get(mime, "")
    has_ext = "." in candidate and not candidate.endswith(".")
    if not has_ext and ext:
        max_stem = max(1, 100 - len(ext))
        candidate = candidate.rstrip(".")[:max_stem] + ext
    else:
        candidate = candidate[:100]

    return candidate or "file"


def _extract_filename(content_disposition: str, uri: str, mime: str) -> str:
    """Önce Content-Disposition, yoksa istek URI'sinin yol taban adından güvenli ad üretir."""
    raw_name: str | None = None
    if content_disposition:
        m_star = _CD_FILENAME_STAR_RE.search(content_disposition)
        if m_star:
            raw_name = m_star.group(1).strip()
        else:
            m_plain = _CD_FILENAME_RE.search(content_disposition)
            if m_plain:
                raw_name = (m_plain.group(1) or m_plain.group(2) or "").strip()

    if not raw_name and uri:
        path_only = uri.split("?", 1)[0].split("#", 1)[0]
        if path_only and not path_only.endswith("/"):
            raw_name = path_only

    return _sanitize_filename(raw_name, mime)


def _decompress_bounded(data: bytes, encoding: str, max_bytes: int) -> tuple[bytes, bool]:
    """
    `gzip` veya `deflate` içeriğini zip-bombasına karşı korumalı sınırlı döngüyle açar.

    Returns:
        (açılmış_baytlar, truncated_mi)
    """
    enc = encoding.strip().lower()
    if enc in ("gzip", "x-gzip"):
        wbits_candidates = (16 + zlib.MAX_WBITS,)
    elif enc == "deflate":
        wbits_candidates = (zlib.MAX_WBITS, -zlib.MAX_WBITS)
    else:
        return data[:max_bytes], len(data) > max_bytes

    for wbits in wbits_candidates:
        try:
            decomp = zlib.decompressobj(wbits)
            out = bytearray()
            truncated = False
            chunk_size = 65536
            idx = 0
            n = len(data)

            while idx < n:
                remaining = max_bytes - len(out)
                if remaining <= 0:
                    truncated = True
                    break
                piece = decomp.decompress(data[idx : idx + chunk_size], remaining)
                out.extend(piece)
                idx += chunk_size
                if decomp.unconsumed_tail:
                    if len(out) >= max_bytes:
                        truncated = True
                        break
                    # Kalan tamponu döngüde tüket
                    tail = decomp.unconsumed_tail
                    while tail:
                        rem = max_bytes - len(out)
                        if rem <= 0:
                            truncated = True
                            break
                        out.extend(decomp.decompress(tail, rem))
                        tail = decomp.unconsumed_tail
                    if truncated:
                        break

            if not truncated:
                rem = max_bytes - len(out)
                if rem > 0:
                    flushed = decomp.flush(rem)
                    out.extend(flushed)
                    if len(out) >= max_bytes and decomp.flush(1):
                        truncated = True
                else:
                    if decomp.flush(1):
                        truncated = True

            return bytes(out), truncated
        except zlib.error:
            continue

    # Bozuk sıkıştırma verisinde çökme; ham baytlara güvenli geri dönüş yap
    return data[:max_bytes], len(data) > max_bytes


@dataclass
class _DirStream:
    """Tek yönlü TCP bayt akışı (sıra numarasına göre yeniden birleştirme)."""

    next_seq: int | None = None
    buf: bytearray = field(default_factory=bytearray)
    pending: dict[int, bytes] = field(default_factory=dict)
    pending_bytes: int = 0
    closed: bool = False

    def feed(
        self,
        seq: int,
        data: bytes,
        *,
        is_syn: bool,
        is_fin_or_rst: bool,
        max_gap_bytes: int,
        allow_auto_start: bool,
    ) -> bool:
        """
        Gelen TCP segmentini akışa ekler.
        Boşluk/tampon sınırı aşılırsa False (akışı düşür) döner.
        """
        # shortcut: out-of-window TCP reordering beyond max_gap_bytes drops the flow rather than buffering indefinitely.
        if is_syn and self.next_seq is None:
            self.next_seq = (seq + 1) & 0xFFFFFFFF

        if data:
            if self.next_seq is None:
                if allow_auto_start and (
                    data.startswith(b"HTTP/1.") or any(data.startswith(p) for p in _HTTP_REQ_PREFIXES)
                ):
                    self.next_seq = seq
                else:
                    # İlk segment henüz gelmediyse (sırasız teslimat) bekleyenlere koy.
                    # Başlangıcı görülmemiş (ör. yarıdan yakalanan TLS indirmesi) akışlar
                    # 20 MB değil yalnızca küçük bir pencere kadar tamponlanır.
                    existing = self.pending.get(seq)
                    if existing is None or len(data) > len(existing):
                        delta = len(data) - (len(existing) if existing is not None else 0)
                        if self.pending_bytes + delta > min(max_gap_bytes, PRESTART_PENDING_BYTES):
                            return False
                        self.pending[seq] = data
                        self.pending_bytes += delta
                    if is_fin_or_rst:
                        self.closed = True
                    return True

            diff = _seq_diff(seq, self.next_seq)
            if diff < 0:
                overlap = -diff
                if overlap >= len(data):
                    # Tam yineleme / yeniden iletim (retransmission) — atla
                    if is_fin_or_rst:
                        self.closed = True
                    return True
                data = data[overlap:]
                seq = self.next_seq
                diff = 0

            if diff > max_gap_bytes:
                return False

            if diff == 0:
                self.buf.extend(data)
                self.next_seq = (self.next_seq + len(data)) & 0xFFFFFFFF
                self._drain_pending()
            else:
                existing = self.pending.get(seq)
                if existing is None or len(data) > len(existing):
                    delta = len(data) - (len(existing) if existing is not None else 0)
                    if self.pending_bytes + delta > max_gap_bytes:
                        return False
                    self.pending[seq] = data
                    self.pending_bytes += delta

        if is_fin_or_rst:
            self.closed = True
        return True

    def _drain_pending(self) -> None:
        """`next_seq` ile bitişik hale gelen bekleyen segmentleri sırayla ekler."""
        assert self.next_seq is not None
        while self.pending:
            # Hızlı yol: tam next_seq'te başlayan segment (O(1); büyük boşluk dolunca sıralama yok)
            seg = self.pending.pop(self.next_seq, None)
            if seg is not None:
                self.pending_bytes -= len(seg)
                piece = seg
            else:
                # Yavaş yol (nadir): next_seq'ten önce başlayıp örtüşen segmentleri tek geçişte ara
                piece = None
                for p_seq in list(self.pending):
                    diff = _seq_diff(p_seq, self.next_seq)
                    if diff > 0:
                        continue
                    old = self.pending.pop(p_seq)
                    self.pending_bytes -= len(old)
                    if -diff < len(old):
                        piece = old[-diff:]
                        break
                if piece is None:
                    return
            self.buf.extend(piece)
            self.next_seq = (self.next_seq + len(piece)) & 0xFFFFFFFF


@dataclass
class _ActiveResponse:
    """Devam etmekte olan bir HTTP/1.x yanıt gövdesinin ayrıştırma durumu."""

    status: int
    headers: dict[str, str]
    req_method: str
    req_uri: str
    req_host: str
    mode: str  # "length" | "chunked" | "eof"
    content_length: int = 0
    consumed_wire_bytes: int = 0
    body: bytearray = field(default_factory=bytearray)
    truncated: bool = False
    # Chunked durum makinesi: "size" | "data" | "crlf" | "trailers"
    chunk_state: str = "size"
    chunk_remaining: int = 0


@dataclass
class _TcpFlow:
    """Tek bir TCP bağlantısının çift yönlü HTTP/1.x yeniden birleştirme durumu."""

    streams: dict[tuple[str, int], _DirStream] = field(default_factory=dict)
    client_ep: tuple[str, int] | None = None
    server_ep: tuple[str, int] | None = None
    last_seen: float = 0.0
    requests: deque[dict[str, str]] = field(default_factory=deque)
    req_skip_bytes: int = 0
    active_resp: _ActiveResponse | None = None
    dropped: bool = False

    def stream_for(self, ep: tuple[str, int]) -> _DirStream:
        st = self.streams.get(ep)
        if st is None:
            st = _DirStream()
            self.streams[ep] = st
        return st


class HttpCarver:
    """
    Canlı ve çevrimdışı (PCAP) TCP trafiğinden şifresiz HTTP/1.x yanıt dosyalarını
    çıkarır, SHA-256 özetini hesaplar ve oturum dizinine `<id>.bin` olarak kaydeder.
    """

    # shortcut: HTTP/2, TLS (encrypted HTTPS), and HTTP request bodies (uploads) are not carved.
    def __init__(
        self,
        output_dir: Path | str | None = None,
        *,
        max_file_bytes: int = MAX_FILE_BYTES,
        max_header_bytes: int = MAX_HEADER_BYTES,
        max_connections: int = MAX_TRACKED_CONNECTIONS,
        idle_timeout: float = CONNECTION_IDLE_TIMEOUT,
        max_files: int = MAX_CARVED_FILES,
        max_total_bytes: int = MAX_TOTAL_BYTES,
    ) -> None:
        self._output_dir = Path(output_dir) if output_dir is not None else DEFAULT_EXTRACTED_DIR
        self._max_file_bytes = max(1, int(max_file_bytes))
        self._max_header_bytes = max(1024, int(max_header_bytes))
        self._max_connections = max(1, int(max_connections))
        self._idle_timeout = max(1.0, float(idle_timeout))
        self._max_files = max(1, int(max_files))
        self._max_total_bytes = max(1, int(max_total_bytes))
        self._max_flow_gap_bytes = self._max_file_bytes + self._max_header_bytes

        self._lock = threading.Lock()
        self._flows: OrderedDict[tuple[tuple[str, int], tuple[str, int]], _TcpFlow] = OrderedDict()
        self._files: list[dict[str, Any]] = []
        self._files_by_id: dict[str, dict[str, Any]] = {}
        self._skipped: int = 0
        self._total_bytes: int = 0

    @property
    def output_dir(self) -> Path:
        return self._output_dir

    def set_output_dir(self, path: Path | str) -> None:
        """Test veya yapılandırma için çıkarılan dosya dizinini değiştirir."""
        with self._lock:
            self._output_dir = Path(path)

    def clear(self) -> None:
        """Akış durumunu, dosya dizinini ve oturuma ait `*.bin` dosyalarını temizler."""
        with self._lock:
            self._flows.clear()
            self._files.clear()
            self._files_by_id.clear()
            self._skipped = 0
            self._total_bytes = 0
            out_dir = self._output_dir

        if out_dir.exists() and out_dir.is_dir():
            for bin_file in out_dir.glob("*.bin"):
                try:
                    if bin_file.is_file():
                        bin_file.unlink()
                except OSError:
                    pass

    def get_files_summary(self) -> dict[str, Any]:
        """`/api/files` uç noktası için en yeniden eskiye çıkarılan dosya listesini döner."""
        with self._lock:
            return {
                "files": list(reversed(self._files)),
                "skipped": self._skipped,
                "total_bytes": self._total_bytes,
            }

    def get_file_record(self, file_id: str) -> tuple[dict[str, Any], Path] | None:
        """
        Yalnızca bellek içi dizinden dosya kaydını bulur.
        `file_id` 16 hex karakter değilse veya kayıt yoksa None döner.
        """
        if not is_valid_file_id(file_id):
            return None
        with self._lock:
            meta = self._files_by_id.get(file_id)
            if meta is None:
                return None
            file_path = self._output_dir / f"{file_id}.bin"
            return dict(meta), file_path

    def feed(
        self,
        raw_packet: Any,
        capture_time: float | None = None,
        *,
        packet_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """
        Tek bir ham Scapy TCP paketini işler ve tamamlanan yeni dosyaların meta
        sözlüklerini döner. Bozuk paketlerde asla istisna fırlatmaz.
        """
        if raw_packet is None or not _SCAPY_OK or TCP is None:
            return []

        try:
            if not raw_packet.haslayer(TCP):
                return []
            if IP is not None and raw_packet.haslayer(IP):
                src_ip = str(raw_packet[IP].src)
                dst_ip = str(raw_packet[IP].dst)
            elif IPv6 is not None and raw_packet.haslayer(IPv6):
                src_ip = str(raw_packet[IPv6].src)
                dst_ip = str(raw_packet[IPv6].dst)
            else:
                return []

            tcp = raw_packet[TCP]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            seq = int(tcp.seq) & 0xFFFFFFFF
            flags_str = str(tcp.flags)
            payload = _transport_payload_bytes(raw_packet, TCP)
        except Exception:
            return []

        is_syn = "S" in flags_str
        is_syn_only = is_syn and "A" not in flags_str
        is_fin_or_rst = "F" in flags_str or "R" in flags_str

        if not payload and not is_syn and not is_fin_or_rst:
            return []

        now = (
            float(capture_time)
            if (capture_time is not None and math.isfinite(capture_time) and capture_time > 0)
            else time.time()
        )
        src_ep = (src_ip, src_port)
        dst_ep = (dst_ip, dst_port)
        flow_key = (src_ep, dst_ep) if src_ep <= dst_ep else (dst_ep, src_ep)

        carved: list[dict[str, Any]] = []
        with self._lock:
            self._evict_idle_locked(now)

            flow = self._flows.get(flow_key)
            if flow is None:
                if not payload and not is_syn:
                    return []
                while len(self._flows) >= self._max_connections:
                    self._flows.popitem(last=False)
                flow = _TcpFlow(last_seen=now)
                self._flows[flow_key] = flow
            else:
                if flow.dropped:
                    return []
                flow.last_seen = now
                self._flows.move_to_end(flow_key)

            # İstemci / sunucu yönünü saptama
            if is_syn_only and flow.client_ep is None:
                flow.client_ep = src_ep
                flow.server_ep = dst_ep
            elif is_syn and "A" in flags_str and flow.server_ep is None:
                flow.server_ep = src_ep
                flow.client_ep = dst_ep

            if payload:
                if payload.startswith(b"HTTP/1."):
                    flow.server_ep = src_ep
                    flow.client_ep = dst_ep
                elif any(payload.startswith(p) for p in _HTTP_REQ_PREFIXES) and flow.client_ep is None:
                    flow.client_ep = src_ep
                    flow.server_ep = dst_ep

            stream = flow.stream_for(src_ep)
            ok = stream.feed(
                seq,
                payload,
                is_syn=is_syn,
                is_fin_or_rst=is_fin_or_rst,
                max_gap_bytes=self._max_flow_gap_bytes,
                allow_auto_start=True,
            )
            if not ok:
                self._drop_flow_locked(flow)
                return []

            # İstemci yönü biliniyorsa istek FIFO'sunu güncelle
            if flow.client_ep is not None and flow.client_ep in flow.streams:
                self._parse_client_requests(flow)

            # Sunucu yönü biliniyorsa yanıtları ayrıştır ve tamamlanan dosyaları çıkar
            if flow.server_ep is not None and flow.server_ep in flow.streams:
                carved = self._parse_server_responses(flow, now, packet_id)
                if flow.dropped:
                    self._drop_flow_locked(flow)

            # Her iki yön de kapandıysa veya RST geldiyse akışı kapat
            if "R" in flags_str:
                if flow.active_resp is not None and flow.active_resp.mode == "eof":
                    meta = self._finalize_response_locked(flow, flow.active_resp, now, packet_id)
                    if meta is not None:
                        carved.append(meta)
                    flow.active_resp = None
                self._flows.pop(flow_key, None)

        return carved

    @staticmethod
    def _drop_flow_locked(flow: _TcpFlow) -> None:
        """
        HTTP olmayan / sınırı aşan akışı tamponlarını boşaltarak işaretler. Sözlükte bırakılır ki
        sonraki paketlerde yeniden tamponlamaya başlamasın; boşta kalınca normal şekilde atılır.
        """
        flow.dropped = True
        flow.streams.clear()
        flow.requests.clear()
        flow.active_resp = None

    def _evict_idle_locked(self, now: float) -> None:
        """Yakalama zamanına göre `idle_timeout` süresini aşan akışları temizler."""
        stale_keys: list[tuple[tuple[str, int], tuple[str, int]]] = []
        for key, flow in self._flows.items():
            if (now - flow.last_seen) > self._idle_timeout:
                stale_keys.append(key)
        for key in stale_keys:
            self._flows.pop(key, None)

    def _parse_client_requests(self, flow: _TcpFlow) -> None:
        """İstemci->sunucu akışından HTTP/1.x istek satırlarını ve Host başlığını FIFO'ya ekler."""
        assert flow.client_ep is not None
        st = flow.streams[flow.client_ep]
        buf = st.buf

        while buf:
            if flow.req_skip_bytes > 0:
                skip = min(flow.req_skip_bytes, len(buf))
                del buf[:skip]
                flow.req_skip_bytes -= skip
                if flow.req_skip_bytes > 0:
                    return

            sep_idx = buf.find(b"\r\n\r\n")
            if sep_idx == -1:
                if len(buf) > self._max_header_bytes:
                    # İstek başlığı sınırı aştıysa temizle ama sunucu akışını bozma
                    buf.clear()
                return

            if sep_idx > self._max_header_bytes:
                buf.clear()
                return

            header_bytes = bytes(buf[:sep_idx])
            del buf[: sep_idx + 4]

            lines = header_bytes.split(b"\r\n")
            if not lines:
                continue
            first_parts = lines[0].split(b" ")
            if len(first_parts) < 3 or not first_parts[2].startswith(b"HTTP/1."):
                continue

            method = first_parts[0].decode("latin-1", errors="replace").upper()
            uri = first_parts[1].decode("latin-1", errors="replace")
            host = ""
            req_content_len = 0

            for line in lines[1:]:
                if b":" not in line:
                    continue
                k_raw, v_raw = line.split(b":", 1)
                k = k_raw.strip().lower()
                v = v_raw.strip().decode("latin-1", errors="replace")
                if k == b"host":
                    host = v
                elif k == b"content-length":
                    try:
                        req_content_len = max(0, int(v))
                    except ValueError:
                        req_content_len = 0

            # shortcut: HTTP request bodies (uploads) are skipped rather than carved.
            if req_content_len > 0:
                flow.req_skip_bytes = req_content_len

            if len(flow.requests) < 256:
                flow.requests.append({"method": method, "uri": uri, "host": host})

    def _parse_server_responses(
        self,
        flow: _TcpFlow,
        now: float,
        packet_id: int | None,
    ) -> list[dict[str, Any]]:
        """Sunucu->istemci akışındaki HTTP/1.x yanıtlarını ayrıştırır (keep-alive destekli)."""
        assert flow.server_ep is not None
        st = flow.streams[flow.server_ep]
        buf = st.buf
        carved: list[dict[str, Any]] = []

        while True:
            # --- 1) Yeni yanıt başlığı bekleniyor ---
            if flow.active_resp is None:
                if not buf:
                    break
                sep_idx = buf.find(b"\r\n\r\n")
                if sep_idx == -1:
                    if len(buf) > self._max_header_bytes:
                        flow.dropped = True
                    break
                if sep_idx > self._max_header_bytes:
                    flow.dropped = True
                    break

                header_bytes = bytes(buf[:sep_idx])
                del buf[: sep_idx + 4]

                lines = header_bytes.split(b"\r\n")
                if not lines or not lines[0].startswith(b"HTTP/1."):
                    flow.dropped = True
                    break

                status_parts = lines[0].split(b" ", 2)
                if len(status_parts) < 2:
                    flow.dropped = True
                    break
                try:
                    status_code = int(status_parts[1])
                except ValueError:
                    flow.dropped = True
                    break

                headers: dict[str, str] = {}
                for line in lines[1:]:
                    if b":" not in line:
                        continue
                    k_raw, v_raw = line.split(b":", 1)
                    k = k_raw.strip().lower().decode("latin-1", errors="replace")
                    v = v_raw.strip().decode("latin-1", errors="replace")
                    if k in headers and k == "transfer-encoding":
                        headers[k] = f"{headers[k]}, {v}"
                    else:
                        headers[k] = v

                # 1xx ara yanıtlar istek FIFO'sundan öğe tüketmez
                if 100 <= status_code < 200:
                    continue

                req = flow.requests.popleft() if flow.requests else {"method": "", "uri": "", "host": ""}

                # 204, 304 ve HEAD yanıtlarının gövdesi yoktur
                if status_code in (204, 304) or req["method"] == "HEAD":
                    continue

                te = headers.get("transfer-encoding", "").lower()
                cl_raw = headers.get("content-length")

                if "chunked" in te:
                    flow.active_resp = _ActiveResponse(
                        status=status_code,
                        headers=headers,
                        req_method=req["method"],
                        req_uri=req["uri"],
                        req_host=req["host"],
                        mode="chunked",
                    )
                elif cl_raw is not None:
                    try:
                        cl = int(cl_raw.split(",", 1)[0].strip())
                    except ValueError:
                        flow.dropped = True
                        break
                    if cl <= 0:
                        continue
                    flow.active_resp = _ActiveResponse(
                        status=status_code,
                        headers=headers,
                        req_method=req["method"],
                        req_uri=req["uri"],
                        req_host=req["host"],
                        mode="length",
                        content_length=cl,
                    )
                else:
                    flow.active_resp = _ActiveResponse(
                        status=status_code,
                        headers=headers,
                        req_method=req["method"],
                        req_uri=req["uri"],
                        req_host=req["host"],
                        mode="eof",
                    )

            # --- 2) Aktif yanıt gövdesini oku ---
            resp = flow.active_resp
            assert resp is not None

            if resp.mode == "length":
                need = resp.content_length - resp.consumed_wire_bytes
                take = min(need, len(buf))
                if take > 0:
                    chunk = bytes(buf[:take])
                    del buf[:take]
                    resp.consumed_wire_bytes += take
                    self._append_body_bounded(resp, chunk)

                if resp.consumed_wire_bytes >= resp.content_length or st.closed:
                    meta = self._finalize_response_locked(flow, resp, now, packet_id)
                    if meta is not None:
                        carved.append(meta)
                    flow.active_resp = None
                    if st.closed and not buf:
                        break
                    continue
                break

            if resp.mode == "chunked":
                done, malformed = self._consume_chunked(resp, buf)
                if malformed:
                    flow.dropped = True
                    flow.active_resp = None
                    break
                if done or st.closed:
                    meta = self._finalize_response_locked(flow, resp, now, packet_id)
                    if meta is not None:
                        carved.append(meta)
                    flow.active_resp = None
                    if st.closed and not buf:
                        break
                    continue
                break

            if resp.mode == "eof":
                if buf:
                    chunk = bytes(buf)
                    buf.clear()
                    self._append_body_bounded(resp, chunk)
                if st.closed:
                    meta = self._finalize_response_locked(flow, resp, now, packet_id)
                    if meta is not None:
                        carved.append(meta)
                    flow.active_resp = None
                break

        return carved

    def _append_body_bounded(self, resp: _ActiveResponse, chunk: bytes) -> None:
        """Yanıt gövdesini `max_file_bytes` sınırıyla biriktirir."""
        if not chunk:
            return
        remaining = self._max_file_bytes - len(resp.body)
        if remaining <= 0:
            resp.truncated = True
            return
        if len(chunk) > remaining:
            resp.body.extend(chunk[:remaining])
            resp.truncated = True
        else:
            resp.body.extend(chunk)

    def _consume_chunked(self, resp: _ActiveResponse, buf: bytearray) -> tuple[bool, bool]:
        """
        HTTP/1.1 `Transfer-Encoding: chunked` gövdesini artımlı olarak çözer.

        Returns:
            (tamamlandı_mı, bozuk_mu)
        """
        while True:
            if resp.chunk_state == "size":
                crlf = buf.find(b"\r\n")
                if crlf == -1:
                    if len(buf) > 1024:
                        return False, True
                    return False, False
                size_line = bytes(buf[:crlf]).split(b";", 1)[0].strip()
                del buf[: crlf + 2]
                try:
                    chunk_len = int(size_line, 16)
                except ValueError:
                    return False, True
                if chunk_len < 0:
                    return False, True
                if chunk_len == 0:
                    resp.chunk_state = "trailers"
                    continue
                resp.chunk_remaining = chunk_len
                resp.chunk_state = "data"

            elif resp.chunk_state == "data":
                if not buf:
                    return False, False
                take = min(resp.chunk_remaining, len(buf))
                chunk = bytes(buf[:take])
                del buf[:take]
                resp.chunk_remaining -= take
                self._append_body_bounded(resp, chunk)
                if resp.chunk_remaining == 0:
                    resp.chunk_state = "crlf"

            elif resp.chunk_state == "crlf":
                if len(buf) < 2:
                    return False, False
                if buf[:2] != b"\r\n":
                    return False, True
                del buf[:2]
                resp.chunk_state = "size"

            elif resp.chunk_state == "trailers":
                # Son 0\r\n ardından doğrudan \r\n veya trailer başlıkları + \r\n\r\n
                if len(buf) >= 2 and buf[:2] == b"\r\n":
                    del buf[:2]
                    return True, False
                end_idx = buf.find(b"\r\n\r\n")
                if end_idx != -1:
                    del buf[: end_idx + 4]
                    return True, False
                if len(buf) > self._max_header_bytes:
                    return False, True
                return False, False

    def _finalize_response_locked(
        self,
        flow: _TcpFlow,
        resp: _ActiveResponse,
        now: float,
        packet_id: int | None,
    ) -> dict[str, Any] | None:
        """Tamamlanan yanıt gövdesini açar, MIME/SHA-256 hesaplar ve `<id>.bin` olarak kaydeder."""
        raw_body = bytes(resp.body)
        if not raw_body:
            return None

        truncated = resp.truncated
        content_encoding = resp.headers.get("content-encoding", "").strip().lower()
        if content_encoding in ("gzip", "x-gzip", "deflate"):
            body, decomp_trunc = _decompress_bounded(raw_body, content_encoding, self._max_file_bytes)
            truncated = truncated or decomp_trunc
        else:
            body = raw_body

        if not body:
            return None

        # Oturum dosya ve disk üst sınırlarını denetle
        if len(self._files) >= self._max_files or (self._total_bytes + len(body)) > self._max_total_bytes:
            self._skipped += 1
            return None

        file_id = secrets.token_hex(8)
        mime = _detect_mime(body, resp.headers.get("content-type", ""))
        filename = _extract_filename(
            resp.headers.get("content-disposition", ""),
            resp.req_uri,
            mime,
        )
        sha256 = hashlib.sha256(body).hexdigest()

        # Depolama yolu asla paket verisinden türetilmez: yalnızca <output_dir>/<id>.bin
        try:
            self._output_dir.mkdir(parents=True, exist_ok=True)
            dest = self._output_dir / f"{file_id}.bin"
            dest.write_bytes(body)
        except OSError:
            self._skipped += 1
            return None

        try:
            ts_str = datetime.fromtimestamp(now).strftime("%H:%M:%S.%f")[:-3]
        except (OverflowError, OSError, ValueError):
            ts_str = datetime.now().strftime("%H:%M:%S.%f")[:-3]

        server_ip, server_port = flow.server_ep if flow.server_ep else ("-", None)
        client_ip, client_port = flow.client_ep if flow.client_ep else ("-", None)

        meta: dict[str, Any] = {
            "id": file_id,
            "filename": filename,
            "mime": mime,
            "size": len(body),
            "sha256": sha256,
            "src_ip": server_ip,
            "src_port": server_port,
            "dst_ip": client_ip,
            "dst_port": client_port,
            "uri": _sanitize_text(resp.req_uri, 200),
            "host": _sanitize_text(resp.req_host, 253),
            "http_status": resp.status,
            "timestamp": ts_str,
            "truncated": truncated,
            "packet_id": packet_id,
        }

        self._files.append(meta)
        self._files_by_id[file_id] = meta
        self._total_bytes += len(body)
        return dict(meta)
