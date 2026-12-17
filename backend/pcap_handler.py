"""
Çevrimdışı PCAP / PCAPNG Adli Analiz (Forensics) ve Dışa Aktarım Yardımcıları.

Siber Güvenlik Notu:
    Olay müdahalesinde (incident response) trafik çoğu zaman canlı izlenmez; daha önce
    Wireshark/tcpdump ile kaydedilmiş bir yakalama dosyası incelenir. Bu modül, yüklenen
    dosyadaki her paketi canlı trafikle BİREBİR aynı ayrıştırıcı ve IDS kurallarından
    geçirir (`PacketSniffer.ingest_offline`); böylece grafikler, en çok konuşan IP'ler,
    uyarılar ve AI bağlamı çevrimdışı dosyada da aynen çalışır.

Güvenlik / Bellek Notları:
    - Dosya diske yazılmaz; bellekteki `BytesIO` üzerinden okunur (geçici dosya kalmaz).
    - Boyut üst sınırı 50 MB'dir; sihirli bayt (magic number) kontrolü ile pcap/pcapng
      dışındaki içerikler (gzip, zip, metin vb.) Scapy'ye hiç verilmeden reddedilir.
    - Scapy'nin `rdpcap` fonksiyonunun içte kullandığı `PcapReader` akış (streaming)
      modunda kullanılır: `rdpcap` tüm paketleri tek listede RAM'e yüklerken burada
      paketler tek tek işlenir; halka tampon yalnızca son 500 paketi tuttuğu için büyük
      dosyalarda bellek kullanımı sabit kalır.
"""

from __future__ import annotations

import io
import logging
import re
from datetime import datetime
from typing import Any, Iterator

from backend.sniffer import PacketSniffer

logger = logging.getLogger(__name__)

try:
    from scapy.all import PcapReader, wrpcap  # type: ignore[import-untyped]
    from scapy.error import Scapy_Exception  # type: ignore[import-untyped]

    SCAPY_PCAP_AVAILABLE = True
except Exception:  # pragma: no cover - ortam bağımlı
    PcapReader = None  # type: ignore[assignment]
    wrpcap = None  # type: ignore[assignment]
    Scapy_Exception = Exception  # type: ignore[assignment,misc]
    SCAPY_PCAP_AVAILABLE = False


MAX_PCAP_BYTES = 50 * 1024 * 1024  # 50 MB
ALLOWED_EXTENSIONS = (".pcap", ".pcapng")

# Klasik pcap (mikro/nano saniye, iki bayt sırası) ve pcapng (Section Header Block) imzaları
PCAP_MAGICS = (
    b"\xa1\xb2\xc3\xd4",
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x4d\x3c\xb2\xa1",
)
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

PCAP_MEDIA_TYPE = "application/vnd.tcpdump.pcap"


class PcapError(Exception):
    """PCAP yükleme / dışa aktarma hatası (HTTP durum kodu + Türkçe mesaj)."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def too_large_error() -> PcapError:
    """50 MB sınırını aşan yüklemeler için ortak 413 hatası."""
    return PcapError(
        f"Dosya çok büyük: en fazla {MAX_PCAP_BYTES // (1024 * 1024)} MB boyutunda bir PCAP/PCAPNG "
        "dosyası yükleyebilirsiniz. Büyük yakalamaları Wireshark'ta (Dosya > Dışa Aktar) "
        "veya 'editcap -c' ile parçalara bölebilirsiniz.",
        status_code=413,
    )


def sanitize_filename(filename: str | None) -> str:
    """
    Kullanıcıdan gelen dosya adını arayüz etiketi için güvenli hale getirir:
    yol bileşenlerini ve kontrol karakterlerini atar, uzunluğu sınırlar ve uzantıyı doğrular.
    """
    if not filename:
        return "yuklenen.pcap"

    base = re.split(r"[\\/]", filename.strip())[-1]
    base = "".join(ch for ch in base if ch.isprintable()).strip()
    if not base:
        return "yuklenen.pcap"

    if not base.lower().endswith(ALLOWED_EXTENSIONS):
        raise PcapError(
            "Desteklenmeyen dosya türü. Yalnızca .pcap veya .pcapng uzantılı yakalama dosyaları kabul edilir.",
            status_code=400,
        )

    if len(base) > 80:
        base = f"{base[:60]}…{base[-16:]}"
    return base


def validate_capture_bytes(data: bytes) -> None:
    """Boyut ve sihirli bayt kontrolü; pcap/pcapng değilse Scapy'ye hiç gönderilmez."""
    if not data:
        raise PcapError("Yüklenen dosya boş. Lütfen geçerli bir PCAP/PCAPNG dosyası seçin.", status_code=400)
    if len(data) > MAX_PCAP_BYTES:
        raise too_large_error()

    magic = data[:4]
    if magic not in PCAP_MAGICS and magic != PCAPNG_MAGIC:
        raise PcapError(
            "Dosya geçerli bir PCAP/PCAPNG yakalama dosyası değil (dosya imzası tanınmadı). "
            "Lütfen Wireshark/tcpdump ile kaydedilmiş bir .pcap veya .pcapng dosyası yükleyin.",
            status_code=400,
        )


def _iter_capture(reader: Any, state: dict[str, Any]) -> Iterator[Any]:
    """
    PcapReader üzerinde akış halinde gezinir. Dosyanın sonu kesik/bozuksa o ana kadar
    okunan paketler korunur ve `state['truncated']` işaretlenir (analiz yarıda çökmez).
    """
    while True:
        try:
            packet = reader.read_packet()
        except EOFError:
            return
        except Exception as exc:
            logger.warning("PCAP okuma beklenmedik şekilde sonlandı: %s", exc)
            state["truncated"] = True
            return
        if packet is None:
            return
        yield packet


def ingest_capture_bytes(sniffer: PacketSniffer, data: bytes, filename: str | None) -> dict[str, Any]:
    """
    Bellekteki pcap/pcapng verisini doğrular ve tüm paketleri sniffer'ın canlı trafikle
    ortak işleme yolundan geçirir. Bloklayıcıdır; `asyncio.to_thread` ile çağrılmalıdır.

    Returns:
        {packets_total, packets_parsed, alerts, source_label, truncated}
    """
    if not SCAPY_PCAP_AVAILABLE or PcapReader is None:
        raise PcapError(
            "Scapy kütüphanesi yüklenemediği için PCAP dosyası okunamıyor. "
            "Lütfen 'pip install -r requirements.txt' ile bağımlılıkları kurun.",
            status_code=500,
        )

    display_name = sanitize_filename(filename)
    validate_capture_bytes(data)

    try:
        reader = PcapReader(io.BytesIO(data))  # type: ignore[misc]
    except (Scapy_Exception, EOFError, ValueError, OSError) as exc:
        logger.info("PCAP başlığı okunamadı: %s", exc)
        raise PcapError(
            "Dosya PCAP/PCAPNG olarak okunamadı; dosya bozuk veya desteklenmeyen bir biçimde olabilir.",
            status_code=400,
        ) from exc

    state: dict[str, Any] = {"truncated": False}
    try:
        stream = _iter_capture(reader, state)
        first_packet = next(stream, None)
        if first_packet is None:
            raise PcapError("Dosyada okunabilir hiçbir paket bulunamadı.", status_code=400)

        def _chain_first() -> Iterator[Any]:
            yield first_packet
            yield from stream

        result = sniffer.ingest_offline(_chain_first(), display_name)
    finally:
        try:
            reader.close()
        except Exception:
            pass

    return {**result, "truncated": state["truncated"]}


class _KeepOpenBytesIO(io.BytesIO):
    """`wrpcap` yazdıktan sonra dosyayı kapatır; içeriği okuyabilmek için close() etkisizdir."""

    def close(self) -> None:  # noqa: D401 - bilinçli olarak no-op
        pass


def packets_to_pcap_bytes(packets: list[Any]) -> bytes:
    """Ham Scapy paketlerini `wrpcap` ile bellekte pcap biçimine yazar."""
    if not packets:
        raise PcapError(
            "Dışa aktarılacak paket yok. Önce canlı yakalama başlatın veya bir PCAP dosyası yükleyin.",
            status_code=404,
        )
    if not SCAPY_PCAP_AVAILABLE or wrpcap is None:
        raise PcapError("Scapy kütüphanesi yüklenemediği için PCAP dışa aktarılamıyor.", status_code=500)

    buffer = _KeepOpenBytesIO()
    try:
        wrpcap(buffer, packets)
    except Exception as exc:
        logger.error("PCAP dışa aktarımı başarısız: %s", exc)
        raise PcapError("Paketler PCAP dosyasına yazılırken beklenmeyen bir hata oluştu.", status_code=500) from exc
    return buffer.getvalue()


def export_filename() -> str:
    """İndirilecek dosya adı: ai-packet-detective-<zaman_damgası>.pcap"""
    return f"ai-packet-detective-{datetime.now().strftime('%Y%m%d-%H%M%S')}.pcap"
