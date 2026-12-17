"""
Arka Plan Ağ Paketi Yakalayıcı ve Ayrıştırıcı (Scapy Sniffer).

Bilgisayar Ağları Notu:
    Bir paket yakalayıcı (packet sniffer), işletim sisteminin ağ sürücüsü
    (Windows'ta Npcap, Linux'ta libpcap/AF_PACKET) üzerinden ağ kartına gelen
    ve giden ham çerçeveleri (Ethernet frame) okur. Bu çerçeveler OSI katmanlarına
    göre soyulur:
        Katman 2 (Veri Bağı): Ethernet / ARP (MAC adresleri)
        Katman 3 (Ağ):        IPv4 / IPv6 / ICMP (IP adresleri)
        Katman 4 (Taşıma):    TCP / UDP (Port numaraları ve TCP bayrakları)
        Katman 7 (Uygulama):  DNS / HTTP / HTTPS (TLS)

Mimari Notu:
    Scapy'nin `sniff()` çağrısı bloklayıcı (blocking) bir işlemdir. FastAPI'nin
    asenkron (asyncio) olay döngüsünü kilitlememek için sniffer ayrı bir daemon
    thread içinde çalışır ve `threading.Event` + `stop_filter` + kısa `timeout`
    kombinasyonu ile anında durdurulabilir.

    Canlı yakalama ile çevrimdışı PCAP analizi (`ingest_offline`) aynı işleme yolunu
    (`_record_packet`: ayrıştırma + tamponlar + sayaçlar + IDS) paylaşır; böylece
    grafikler, IDS uyarıları ve AI bağlamı iki kaynakta da birebir aynı çalışır.
"""

from __future__ import annotations

import math
import os
import socket
import threading
import time
from collections import Counter, OrderedDict, deque
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable

import psutil

from backend.anomaly_detector import AnomalyDetector
from backend.carver import HttpCarver
from backend.flows import FlowTable
from backend.ja3 import ja3_hash, ja3_string, parse_client_hello
from backend.parser import _transport_payload_bytes, extract_sni, sanitize_hostname
from backend.rule_loader import RuleEngine

# Scapy importu: Npcap yoksa uyarı verebilir ama modül yüklemesini kırmamalı.
try:
    from scapy.all import (  # type: ignore[import-untyped]
        ARP,
        DNS,
        DNSQR,
        DNSRR,
        ICMP,
        IP,
        TCP,
        UDP,
        Ether,
        IPv6,
        Raw,
        conf,
        get_if_list,
        sniff,
    )

    SCAPY_AVAILABLE = True
    SCAPY_IMPORT_ERROR: str | None = None
except Exception as exc:  # pragma: no cover - ortam bağımlı
    SCAPY_AVAILABLE = False
    SCAPY_IMPORT_ERROR = str(exc)


class SnifferStartError(Exception):
    """Sniffer başlatılamadığında (Npcap eksik, yetki yok vb.) fırlatılan hata."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class PacketSniffer:
    """
    Ayrı thread'de çalışan, son 500 paketi halka tamponda (ring buffer) tutan
    ve her paketi anomali motorundan geçiren canlı paket yakalayıcı.
    """

    # HTTP metot ve yanıt başlangıç imzaları (Port 80 dışındaki düz metin HTTP tespiti için)
    HTTP_SIGNATURES = (
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"HTTP/1.",
        b"HTTP/2",
    )

    # TCP bayrak haritası: Scapy bit bayraklarını okunabilir kısaltmalara çevirir
    TCP_FLAG_MAP = (
        ("S", "SYN"),
        ("A", "ACK"),
        ("F", "FIN"),
        ("R", "RST"),
        ("P", "PSH"),
        ("U", "URG"),
    )

    # Windows'ta listelenmemesi gereken sanal alt sürücü / filtre adaptörü imzaları (büyük/küçük harf duyarsız)
    EXCLUDED_INTERFACE_SUBSTRINGS = (
        "Npcap Packet Driver",
        "QoS Packet Scheduler",
        "WFP",
        "Filter Driver",
        "NDIS Light-Weight Filter",
        "WAN Miniport",
        "Wi-Fi Direct",
        "6to4",
        "Teredo",
        "IP-HTTPS",
        "Hata Ayıklayıcısı",
        "Bluetooth",
    )

    # Oturum boyunca IP başına paket sayacı (rapor için). Bellek sınırı aşılırsa en az
    # konuşan IP'ler budanır; böylece tarama trafiğinde bile RAM sabit kalır.
    MAX_TRACKED_TALKERS = 20_000
    # Rapor için oturumdaki tüm uyarıların hafif kopyası (üst sınır güvenlik ağıdır)
    MAX_ALERT_LOG = 10_000
    # SNI / ters DNS alan adı haritası üst sınırı (LRU)
    MAX_HOSTNAMES = 2048
    # Zaman çizelgesi saniyelik kovalar (son 1 saat = 3600 sn)
    MAX_TIMELINE_BUCKETS = 3600
    # Oturum başına JA3 parmak izi istatistik üst sınırları
    MAX_TRACKED_JA3 = 4096
    MAX_JA3_CLIENTS_PER_HASH = 64
    JA3_BLOCKLIST_COOLDOWN_SECONDS = 60.0

    def __init__(
        self,
        max_packets: int = 500,
        max_alerts: int = 200,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        extracted_dir: Path | str | None = None,
        rules_path: Path | str | None = None,
    ) -> None:
        # Bellek Yönetimi (Ring Buffer):
        # deque(maxlen=500) dolduğunda en eski paketi otomatik siler, böylece RAM sabit kalır.
        self._packets: deque[dict[str, Any]] = deque(maxlen=max_packets)
        # PCAP dışa aktarımı için ham Scapy paketleri (ayrıştırılmış sözlüklerle birlikte temizlenir)
        self._raw_packets: deque[Any] = deque(maxlen=max_packets)
        self._alerts: deque[dict[str, Any]] = deque(maxlen=max_alerts)
        self._alert_log: deque[dict[str, Any]] = deque(maxlen=self.MAX_ALERT_LOG)
        self._dns_queries: deque[dict[str, str]] = deque(maxlen=50)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._detector = AnomalyDetector(cooldown_seconds=15.0)
        self._rule_engine = RuleEngine(
            rules_path=rules_path,
            alert_builder=self._detector.build_alert,
        )
        self._carver = HttpCarver(output_dir=extracted_dir)
        self._flows = FlowTable()
        self._on_event = on_event

        self._is_running: bool = False
        self._interface: str | None = None
        self._interface_label: str | None = None
        self._last_error: str | None = None

        self._packet_counter: int = 0
        self._protocol_counts: Counter[str] = Counter()
        self._talker_counts: Counter[str] = Counter()
        self._alert_total: int = 0

        # JA3 oturum sayaçları ve engelli liste bastırma tablosu (tümü sınırlı)
        self._ja3_counts: Counter[str] = Counter()
        self._ja3_clients: dict[str, set[str]] = {}
        self._ja3_blocklist_cooldowns: dict[tuple[str, str], float] = {}
        self._ja3_time_base: str | None = None

        # IP -> {"hostname": ..., "source": "sni"|"rdns"} sınırlı LRU haritası
        self._hostnames: OrderedDict[str, dict[str, str]] = OrderedDict()
        # int(epoch_saniye) -> [paket_sayısı, bayt_sayısı] zaman çizelgesi kovaları
        self._timeline_buckets: OrderedDict[int, list[int]] = OrderedDict()

        # Veri kaynağı: None (boş oturum) | "live" (canlı yakalama) | "pcap" (çevrimdışı dosya)
        self._source_kind: str | None = None
        # Oturum başlangıç zamanı (SQLite oturum geçmişi için)
        self._session_started_at: str | None = None
        # PCAP dosyası işlenirken canlı yakalama / ikinci yükleme başlatılmasın
        self._offline_busy: bool = False

    @property
    def carver(self) -> HttpCarver:
        return self._carver

    @property
    def rule_engine(self) -> RuleEngine:
        return self._rule_engine

    @property
    def flows(self) -> FlowTable:
        return self._flows

    def set_event_callback(self, callback: Callable[[dict[str, Any]], None] | None) -> None:
        """Sniffer thread'inden FastAPI/WebSocket katmanına olay iletecek geri çağrıyı atar."""
        self._on_event = callback

    @property
    def is_running(self) -> bool:
        return self._is_running

    @property
    def active_interface(self) -> str | None:
        return self._interface

    @property
    def active_interface_label(self) -> str | None:
        return self._interface_label

    @property
    def source_kind(self) -> str | None:
        return self._source_kind

    @property
    def is_ingesting(self) -> bool:
        return self._offline_busy

    @staticmethod
    def _normalize_iface_text(text: str) -> str:
        """Türkçe İ/I/ı karakterleri dahil büyük/küçük harf duyarsız normalizasyon."""
        return (text or "").replace("İ", "i").replace("I", "i").replace("ı", "i").casefold()

    @classmethod
    def _is_excluded_interface(cls, name: str, description: str) -> bool:
        """Arayüz adı veya açıklamasında sanal alt sürücü imzası geçiyorsa True döner."""
        haystack = cls._normalize_iface_text(f"{name or ''} {description or ''}")
        return any(cls._normalize_iface_text(token) in haystack for token in cls.EXCLUDED_INTERFACE_SUBSTRINGS)

    @classmethod
    def list_interfaces(cls) -> list[dict[str, Any]]:
        """
        Sistemdeki ağ arayüzlerini insan tarafından okunabilir isimlerle listeler.

        Windows'ta `scapy.arch.windows.get_windows_if_list()` ile dostu ad ("Wi-Fi",
        "Ethernet") ve adaptör açıklaması alınır, `psutil` ile aktiflik (is_up) ve IPv4
        bilgileri zenginleştirilir. Diğer işletim sistemlerinde `conf.ifaces` / `psutil` kullanılır.
        """
        psutil_addrs = psutil.net_if_addrs()
        psutil_stats = psutil.net_if_stats()
        interfaces: list[dict[str, Any]] = []

        # psutil verilerinden isim -> (ipv4, is_up) eşlemesi hazırla
        psutil_ipv4: dict[str, str] = {}
        for if_name, addr_list in psutil_addrs.items():
            for addr in addr_list:
                if addr.family == socket.AF_INET and addr.address:
                    psutil_ipv4[if_name] = addr.address
                    break

        if os.name == "nt" and SCAPY_AVAILABLE:
            try:
                from scapy.arch.windows import get_windows_if_list  # type: ignore[import-untyped]

                win_ifaces = get_windows_if_list()
                seen_ids: set[str] = set()

                for item in win_ifaces:
                    friendly_name = (item.get("name") or "").strip()
                    description = (item.get("description") or "").strip()
                    if cls._is_excluded_interface(friendly_name, description):
                        continue
                    guid = (item.get("guid") or "").strip()
                    mac = (item.get("mac") or "").strip()
                    ips = item.get("ips") or []

                    # IPv4 adresini öncelikle Scapy listesinden, yoksa psutil'den bul
                    ipv4 = next(
                        (ip for ip in ips if isinstance(ip, str) and "." in ip and not ip.startswith("169.254.")),
                        psutil_ipv4.get(friendly_name, ""),
                    )
                    if not ipv4:
                        ipv4 = next((ip for ip in ips if isinstance(ip, str) and "." in ip), "")

                    # Scapy'nin Npcap ile Türkçe karakter sorunu yaşamadan açabilmesi için
                    # mümkünse NPF GUID yolunu (\\Device\\NPF_{...}) kimlik olarak kullanıyoruz.
                    if guid and guid.startswith("{"):
                        scapy_id = f"\\Device\\NPF_{guid}"
                    elif friendly_name:
                        scapy_id = friendly_name
                    else:
                        continue

                    if scapy_id in seen_ids:
                        continue
                    seen_ids.add(scapy_id)

                    stat = psutil_stats.get(friendly_name)
                    is_up = bool(stat.isup) if stat else bool(ipv4)

                    base_title = friendly_name or description or scapy_id
                    if description and description.lower() != base_title.lower():
                        label = f"{base_title} — {description}"
                    else:
                        label = base_title
                    if ipv4:
                        label = f"{label} ({ipv4})"

                    interfaces.append(
                        {
                            "id": scapy_id,
                            "name": friendly_name or description,
                            "description": description,
                            "label": label,
                            "ip": ipv4,
                            "mac": mac,
                            "is_up": is_up,
                        }
                    )
            except Exception:
                # Windows listesi alınamazsa aşağıdaki genel yedeğe düş
                interfaces = []

        # Yedek / Linux & macOS yöntemi: conf.ifaces veya psutil
        if not interfaces and SCAPY_AVAILABLE:
            try:
                for iface_obj in conf.ifaces.values():
                    scapy_id = getattr(iface_obj, "network_name", None) or getattr(iface_obj, "name", "")
                    friendly = getattr(iface_obj, "name", scapy_id)
                    description = getattr(iface_obj, "description", "") or ""
                    if cls._is_excluded_interface(str(friendly), str(description)):
                        continue
                    ipv4 = getattr(iface_obj, "ip", "") or psutil_ipv4.get(friendly, "")
                    mac = getattr(iface_obj, "mac", "") or ""
                    stat = psutil_stats.get(friendly)
                    is_up = bool(stat.isup) if stat else bool(ipv4)

                    if not scapy_id:
                        continue
                    label = friendly
                    if description and description != friendly:
                        label = f"{friendly} — {description}"
                    if ipv4:
                        label = f"{label} ({ipv4})"

                    interfaces.append(
                        {
                            "id": str(scapy_id),
                            "name": str(friendly),
                            "description": str(description),
                            "label": label,
                            "ip": str(ipv4),
                            "mac": str(mac),
                            "is_up": is_up,
                        }
                    )
            except Exception:
                for raw_name in get_if_list():
                    ipv4 = psutil_ipv4.get(raw_name, "")
                    stat = psutil_stats.get(raw_name)
                    is_up = bool(stat.isup) if stat else bool(ipv4)
                    label = f"{raw_name} ({ipv4})" if ipv4 else raw_name
                    interfaces.append(
                        {
                            "id": raw_name,
                            "name": raw_name,
                            "description": "",
                            "label": label,
                            "ip": ipv4,
                            "mac": "",
                            "is_up": is_up,
                        }
                    )

        # Scapy hiç yoksa en azından psutil arayüzlerini göster
        if not interfaces:
            for if_name in psutil_addrs.keys():
                ipv4 = psutil_ipv4.get(if_name, "")
                stat = psutil_stats.get(if_name)
                is_up = bool(stat.isup) if stat else bool(ipv4)
                label = f"{if_name} ({ipv4})" if ipv4 else if_name
                interfaces.append(
                    {
                        "id": if_name,
                        "name": if_name,
                        "description": "",
                        "label": label,
                        "ip": ipv4,
                        "mac": "",
                        "is_up": is_up,
                    }
                )

        # Aktif ve IPv4 adresi olan gerçek ağ kartlarını (Wi-Fi/Ethernet) üstte sırala
        interfaces.sort(
            key=lambda x: (
                not x["is_up"],
                not bool(x["ip"]) or x["ip"].startswith("127."),
                x["name"].lower(),
            )
        )
        return interfaces

    @staticmethod
    def _translate_capture_error(exc: Exception, interface: str) -> SnifferStartError:
        """
        Scapy / Npcap / işletim sistemi yetki hatalarını öğrenci ve kullanıcı için
        açık, yönlendirici Türkçe hata mesajlarına dönüştürür.
        """
        raw_msg = str(exc)
        lower_msg = raw_msg.lower()

        if isinstance(exc, PermissionError) or any(
            token in lower_msg
            for token in ("permission denied", "operation not permitted", "access is denied", "erişim engellendi")
        ):
            return SnifferStartError(
                "Paket yakalama başlatılamadı: Yönetici (Administrator) yetkisi gerekiyor. "
                "Lütfen PowerShell veya Komut İstemini 'Yönetici olarak çalıştır' ile açıp "
                "sunucuyu yeniden başlatın.",
                status_code=403,
            )

        if any(
            token in lower_msg
            for token in ("winpcap", "npcap", "wpcap", "layer 2", "libpcap", "pcap is not")
        ):
            return SnifferStartError(
                "Npcap sürücüsü bulunamadı veya aktif değil! Windows ortamında canlı ağ paketi "
                "yakalayabilmek için https://npcap.com adresinden Npcap'i indirin ve kurulumda "
                "'Install Npcap in WinPcap API-compatible Mode' seçeneğini işaretleyip sunucuyu "
                "yeniden başlatın.",
                status_code=503,
            )

        if any(
            token in lower_msg
            for token in ("no such device", "error opening adapter", "cannot find", "not found", "cannot open")
        ):
            return SnifferStartError(
                f"Seçilen ağ arayüzü ('{interface}') açılamadı. Ağ kartı devre dışı olabilir veya "
                "Npcap bu arayüzü desteklemiyor olabilir. Lütfen listeden aktif bir Wi-Fi/Ethernet kartı seçin.",
                status_code=400,
            )

        return SnifferStartError(
            f"Paket yakalama başlatılırken beklenmeyen bir ağ hatası oluştu: {raw_msg}",
            status_code=500,
        )

    def _preflight_check(self, interface: str) -> None:
        """
        Arka plan thread'i başlatılmadan önce Npcap, yönetici yetkisi ve seçilen
        arayüzün açılabilirliğini anında doğrular. Böylece REST API isteği hata
        varsa doğrudan net bir Türkçe mesajla yanıt verebilir.
        """
        if not SCAPY_AVAILABLE:
            raise SnifferStartError(
                f"Scapy kütüphanesi yüklenemedi ({SCAPY_IMPORT_ERROR}). "
                "Lütfen 'pip install -r requirements.txt' ile bağımlılıkları kurun.",
                status_code=500,
            )

        if os.name == "nt" and not getattr(conf, "use_pcap", False):
            raise SnifferStartError(
                "Npcap sürücüsü algılanamadı (Scapy pcap desteği kapalı). "
                "Lütfen https://npcap.com adresinden Npcap'i 'WinPcap API-compatible Mode' "
                "seçeneği ile kurun ve terminali yönetici olarak yeniden başlatın.",
                status_code=503,
            )

        # Kısa bir Katman-2 dinleme soketi açıp kapatarak yetki + sürücü + arayüz testi yap
        test_socket = None
        try:
            test_socket = conf.L2listen(iface=interface)
        except Exception as exc:
            raise self._translate_capture_error(exc, interface) from exc
        finally:
            if test_socket is not None:
                try:
                    test_socket.close()
                except Exception:
                    pass

    def start(self, interface: str, interface_label: str | None = None) -> dict[str, Any]:
        """Seçilen ağ arayüzünde canlı paket yakalamayı arka plan thread'inde başlatır."""
        if not interface or not interface.strip():
            raise SnifferStartError("Lütfen dinlemek istediğiniz bir ağ arayüzü seçin.", status_code=400)

        prev_thread: threading.Thread | None = None
        with self._lock:
            if self._offline_busy:
                raise SnifferStartError(
                    "Bir PCAP dosyası şu anda analiz ediliyor. Lütfen işlem bitince tekrar deneyin.",
                    status_code=409,
                )
            if self._is_running:
                return {
                    "is_running": True,
                    "interface": self._interface,
                    "interface_label": self._interface_label,
                    "message": "Paket yakalama zaten aktif.",
                }
            # Önceki stop() sonrası hâlâ kapanmakta olan bir thread varsa referansını al
            prev_thread = self._thread
            if prev_thread is not None and prev_thread.is_alive():
                self._stop_event.set()

        # İki sniffer thread'inin aynı anda çalışmasını önlemek için eski thread'in kapanmasını bekle
        if prev_thread is not None and prev_thread.is_alive():
            prev_thread.join(timeout=2.0)
            if prev_thread.is_alive():
                raise SnifferStartError(
                    "Önceki paket yakalama oturumu henüz sonlanmadı. Lütfen 1-2 saniye sonra tekrar deneyin.",
                    status_code=409,
                )

        # Hata varsa thread açmadan önce anında yakala ve kullanıcıya net Türkçe mesaj dön
        self._preflight_check(interface)

        # Önceki oturum bir PCAP dosyasıysa canlı trafikle karışmaması için temiz sayfa aç
        if self._source_kind == "pcap":
            self.clear()
            self._emit_event({"type": "cleared"})

        with self._lock:
            if self._offline_busy:
                raise SnifferStartError(
                    "Bir PCAP dosyası şu anda analiz ediliyor. Lütfen işlem bitince tekrar deneyin.",
                    status_code=409,
                )
            if self._is_running:
                return {
                    "is_running": True,
                    "interface": self._interface,
                    "interface_label": self._interface_label,
                    "message": "Paket yakalama zaten aktif.",
                }

            # Her oturum kendi stop_event nesnesini kullanır; eski thread yeni oturumu etkileyemez
            session_stop_event = threading.Event()
            self._stop_event = session_stop_event
            self._interface = interface
            self._interface_label = interface_label or interface
            self._source_kind = "live"
            self._session_started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self._last_error = None
            self._is_running = True

            self._thread = threading.Thread(
                target=self._sniff_loop,
                args=(interface, session_stop_event),
                name="ai-packet-detective-sniffer",
                daemon=True,
            )
            self._thread.start()
            iface_snapshot = self._interface
            label_snapshot = self._interface_label

        self._emit_event(
            {
                "type": "status",
                "is_running": True,
                "interface": iface_snapshot,
                "interface_label": label_snapshot,
            }
        )

        return {
            "is_running": True,
            "interface": iface_snapshot,
            "interface_label": label_snapshot,
            "message": f"Paket yakalama başlatıldı ({label_snapshot}).",
        }

    def stop(self) -> dict[str, Any]:
        """
        Arka plandaki Scapy thread'ini join ile bloklamadan anında durdurma sinyali gönderir.
        Thread kısa sniff timeout'u (0.5 sn) sayesinde kendi kendine temizce sonlanır.
        """
        with self._lock:
            was_running = self._is_running
            self._stop_event.set()
            self._is_running = False
            iface_snapshot = self._interface
            label_snapshot = self._interface_label

        self._emit_event(
            {
                "type": "status",
                "is_running": False,
                "interface": iface_snapshot,
                "interface_label": label_snapshot,
            }
        )

        return {
            "is_running": False,
            "was_running": was_running,
            "interface": iface_snapshot,
            "message": "Paket yakalama durduruldu." if was_running else "Paket yakalama zaten durdurulmuş.",
        }

    def clear(self) -> None:
        """Hafızadaki paket tamponunu, uyarıları, istatistikleri ve IDS durumunu sıfırlar."""
        with self._lock:
            self._packets.clear()
            self._raw_packets.clear()
            self._alerts.clear()
            self._alert_log.clear()
            self._dns_queries.clear()
            self._packet_counter = 0
            self._protocol_counts.clear()
            self._talker_counts.clear()
            self._hostnames.clear()
            self._timeline_buckets.clear()
            self._ja3_counts.clear()
            self._ja3_clients.clear()
            self._ja3_blocklist_cooldowns.clear()
            self._ja3_time_base = None
            self._alert_total = 0
            self._session_started_at = None
            # PCAP oturumu temizlendiyse dosya adı etiketi de anlamını yitirir
            if self._source_kind == "pcap":
                self._source_kind = None
                self._interface_label = None
        self._detector.reset()
        self._rule_engine.reset()
        self._carver.clear()
        self._flows.clear()

    def _sniff_loop(self, iface: str, stop_event: threading.Event) -> None:
        """
        Ayrı thread içinde çalışan Scapy dinleme döngüsü.
        `stop_filter` paket geldiğinde anında durdurur; `timeout=0.5` ise hiç paket
        gelmeyen sessiz bir arayüzde bile thread'in yarım saniye içinde kapanmasını sağlar.
        """
        current_thread = threading.current_thread()
        try:
            while not stop_event.is_set():
                sniff(
                    iface=iface,
                    prn=lambda pkt: self._handle_packet(pkt, stop_event),
                    store=False,
                    timeout=0.5,
                    stop_filter=lambda _: stop_event.is_set(),
                )
        except Exception as exc:
            if not stop_event.is_set():
                translated = self._translate_capture_error(exc, iface or "")
                with self._lock:
                    is_current = self._thread is current_thread
                    if is_current:
                        self._last_error = translated.message
                        self._is_running = False
                    iface_snapshot = self._interface
                    label_snapshot = self._interface_label
                if is_current:
                    self._emit_event({"type": "error", "message": translated.message})
                    self._emit_event(
                        {
                            "type": "status",
                            "is_running": False,
                            "interface": iface_snapshot,
                            "interface_label": label_snapshot,
                        }
                    )
        finally:
            # Yalnızca bu thread hâlâ aktif oturumun thread'i ise bayrağı/referansı temizle;
            # böylece gecikmeli kapanan eski thread yeni başlatılan oturumu bozmaz.
            with self._lock:
                if self._thread is current_thread:
                    self._is_running = False
                    self._thread = None

    def _handle_packet(self, raw_packet: Any, stop_event: threading.Event | None = None) -> None:
        """Scapy'nin her yeni canlı paket için çağırdığı işleyici."""
        active_stop = stop_event if stop_event is not None else self._stop_event
        if active_stop.is_set():
            return

        carved_files: list[dict[str, Any]] = []
        result = self._record_packet(
            raw_packet,
            cancel_check=active_stop.is_set,
            out_carved=carved_files,
        )
        if result is None:
            return
        parsed, triggered_alerts = result

        # WebSocket istemcilerine paketi ve güncel sayıları gönder
        self._emit_event({"type": "packet", "packet": parsed, "stats": self._stats_snapshot()})

        # Anomali varsa her uyarıyı ayrı gerçek zamanlı olay olarak yayınla
        for alert in triggered_alerts:
            self._emit_event({"type": "alert", "alert": alert})

        # Yeni çıkarılan HTTP dosyalarını anlık yayınla
        for file_meta in carved_files:
            self._emit_event({"type": "file", "file": file_meta})

    @staticmethod
    def _extract_raw_payload_and_transport(raw_packet: Any) -> tuple[bytes, str | None]:
        """Özel kural motoru ve akış tablosu için ham taşıma yükü ile protokolü çıkarır."""
        if not SCAPY_AVAILABLE or raw_packet is None:
            return b"", None
        try:
            if TCP is not None and raw_packet.haslayer(TCP):
                return _transport_payload_bytes(raw_packet, TCP), "tcp"
            if UDP is not None and raw_packet.haslayer(UDP):
                return _transport_payload_bytes(raw_packet, UDP), "udp"
            if ICMP is not None and raw_packet.haslayer(ICMP):
                raw_data = bytes(raw_packet[Raw].load) if (Raw is not None and raw_packet.haslayer(Raw)) else b""
                return raw_data, "icmp"
            if ARP is not None and raw_packet.haslayer(ARP):
                return b"", "arp"
            if Raw is not None and raw_packet.haslayer(Raw):
                return bytes(raw_packet[Raw].load), None
        except Exception:
            return b"", None
        return b"", None

    def _track_ja3_and_check_blocklist(
        self,
        parsed: dict[str, Any],
        capture_time: float | None,
    ) -> dict[str, Any] | None:
        """
        JA3 oturum sayaçlarını günceller; parmak izi `ja3_blocklist` içindeyse
        (hash, src_ip) bazlı bastırma ile yüksek önemde IDS uyarısı üretir.
        """
        ja3_md5 = parsed.get("ja3")
        if not ja3_md5 or not isinstance(ja3_md5, str):
            return None

        src_ip = str(parsed.get("src_ip") or "-")
        time_base = "wall" if capture_time is None else "capture"
        now = time.monotonic() if capture_time is None else float(capture_time)
        should_alert = False

        with self._lock:
            if self._ja3_time_base != time_base:
                self._ja3_blocklist_cooldowns.clear()
                self._ja3_time_base = time_base

            self._ja3_counts[ja3_md5] += 1
            clients = self._ja3_clients.get(ja3_md5)
            if clients is None:
                clients = set()
                self._ja3_clients[ja3_md5] = clients
            if src_ip and src_ip != "-" and len(clients) < self.MAX_JA3_CLIENTS_PER_HASH:
                clients.add(src_ip)

            if len(self._ja3_counts) > self.MAX_TRACKED_JA3:
                keep = dict(self._ja3_counts.most_common(self.MAX_TRACKED_JA3 // 2))
                self._ja3_counts = Counter(keep)
                self._ja3_clients = {h: c for h, c in self._ja3_clients.items() if h in keep}

            if self._rule_engine.is_ja3_blocklisted(ja3_md5):
                cd_key = (ja3_md5, src_ip)
                last_sent = self._ja3_blocklist_cooldowns.get(cd_key)
                if last_sent is None or (now - last_sent) >= self.JA3_BLOCKLIST_COOLDOWN_SECONDS:
                    self._ja3_blocklist_cooldowns[cd_key] = now
                    if len(self._ja3_blocklist_cooldowns) > self.MAX_TRACKED_JA3:
                        expired = [
                            k
                            for k, t_val in self._ja3_blocklist_cooldowns.items()
                            if (now - t_val) > self.JA3_BLOCKLIST_COOLDOWN_SECONDS * 2
                        ]
                        for k in expired:
                            self._ja3_blocklist_cooldowns.pop(k, None)
                    should_alert = True

        if not should_alert:
            return None

        sni_suffix = f" (SNI: {parsed['sni']})" if parsed.get("sni") else ""
        return self._detector.build_alert(
            rule_id="ja3_blocklist",
            severity="high",
            title="Yüksek Risk: Engelli Listede JA3 Parmak İzi",
            description=(
                f"{src_ip} -> {parsed.get('dst_ip', '-')}:{parsed.get('dst_port', '-')} "
                f"TLS ClientHello paketinde engelli listedeki JA3 parmak izi tespit edildi: "
                f"{ja3_md5}{sni_suffix}."
            ),
            packet=parsed,
        )

    def classify_ja3(self, ja3_md5: str | None) -> str | None:
        """
        Oturumdaki JA3 parmak izini sınıflandırır:
            - `blocklisted`: rules.yaml `ja3_blocklist` içinde
            - `rare`: yalnızca 1 istemci IP'den ve oturumda ≤ 2 kez görüldü
            - `common`: diğer tüm durumlar
        """
        if not ja3_md5:
            return None
        if self._rule_engine.is_ja3_blocklisted(ja3_md5):
            return "blocklisted"
        with self._lock:
            count = self._ja3_counts.get(ja3_md5, 0)
            client_count = len(self._ja3_clients.get(ja3_md5, ()))
        if client_count <= 1 and count <= 2:
            return "rare"
        return "common"

    def _record_packet(
        self,
        raw_packet: Any,
        capture_time: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
        out_carved: list[dict[str, Any]] | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
        """
        Canlı ve çevrimdışı (PCAP) trafiğin ORTAK işleme yolu: paketi ayrıştırır,
        IDS (yerleşik + harici rules.yaml + JA3 blocklist), akış tablosu, HTTP dosya
        çıkarıcı ve halka tamponlara yazar. Olay yayını çağıran tarafa bırakılır.

        Args:
            capture_time: PCAP paketinin kendi yakalanma zamanı (epoch sn). Canlıda None.
            cancel_check: True dönerse (ör. Durdur'a basıldı) paket kaydedilmez.
            out_carved: Verilirse yeni çıkarılan dosya meta verileri bu listeye eklenir.

        Returns:
            (ayrıştırılmış_paket, tetiklenen_uyarılar) veya paket işlenemediyse None.
        """
        parsed = self._parse_packet(raw_packet, capture_time)
        if parsed is None or (cancel_check is not None and cancel_check()):
            return None

        payload_bytes, transport_proto = self._extract_raw_payload_and_transport(raw_packet)

        # 1) Yerleşik durumlu IDS kuralları (PCAP'te paket zamanıyla)
        triggered_alerts = self._detector.analyze(parsed, timestamp=capture_time)
        # 2) Harici rules.yaml kuralları
        triggered_alerts.extend(
            self._rule_engine.evaluate(parsed, payload_bytes=payload_bytes, now=capture_time)
        )
        # 3) JA3 sayaç takibi ve engelli liste kontrolü
        ja3_alert = self._track_ja3_and_check_blocklist(parsed, capture_time)
        if ja3_alert is not None:
            triggered_alerts.append(ja3_alert)

        if cancel_check is not None and cancel_check():
            return None

        if triggered_alerts:
            parsed["has_alert"] = True
            parsed["alert_ids"] = [a["id"] for a in triggered_alerts if a.get("id") is not None]

        # 4) Zeek tarzı bağlantı akış tablosu (oturumun tamamı)
        self._flows.update(
            parsed,
            capture_time=capture_time,
            alert_count=len(triggered_alerts),
            transport=transport_proto,
        )

        # 5) HTTP/1.x dosya çıkarıcı (tüm IPv4/IPv6 TCP paketleri; FIN/RST kapanışları dahil)
        if transport_proto == "tcp":
            carved = self._carver.feed(raw_packet, capture_time, packet_id=parsed["id"])
            if carved and out_carved is not None:
                out_carved.extend(carved)

        bucket_ts = (
            int(capture_time)
            if (capture_time is not None and math.isfinite(capture_time) and capture_time > 0)
            else int(time.time())
        )
        pkt_len = int(parsed.get("length") or 0)

        with self._lock:
            self._packets.append(parsed)
            self._raw_packets.append(raw_packet)
            self._protocol_counts[parsed["protocol"]] += 1
            self._count_talkers(parsed)
            bucket = self._timeline_buckets.get(bucket_ts)
            if bucket is None:
                self._timeline_buckets[bucket_ts] = [1, pkt_len]
                while len(self._timeline_buckets) > self.MAX_TIMELINE_BUCKETS:
                    self._timeline_buckets.popitem(last=False)
            else:
                bucket[0] += 1
                bucket[1] += pkt_len
            if parsed.get("dns_query"):
                self._dns_queries.append(
                    {
                        "timestamp": parsed["timestamp"],
                        "query": parsed["dns_query"],
                        "src_ip": parsed["src_ip"],
                    }
                )
            if triggered_alerts:
                for alert in triggered_alerts:
                    self._alerts.append(alert)
                    self._alert_log.append(self._compact_alert(alert))
                self._alert_total += len(triggered_alerts)

        return parsed, triggered_alerts

    def _count_talkers(self, parsed: dict[str, Any]) -> None:
        """Oturum genelinde IP başına paket sayısını günceller (kilit çağıran tarafta tutulur)."""
        for ip in (parsed.get("src_ip"), parsed.get("dst_ip")):
            if ip and ip != "-":
                self._talker_counts[ip] += 1
        if len(self._talker_counts) > self.MAX_TRACKED_TALKERS:
            keep = self._talker_counts.most_common(self.MAX_TRACKED_TALKERS // 2)
            self._talker_counts = Counter(dict(keep))

    @staticmethod
    def _compact_alert(alert: dict[str, Any]) -> dict[str, Any]:
        """Rapor için uyarının paket kopyası olmadan hafif sürümü."""
        return {
            key: alert.get(key)
            for key in ("id", "timestamp", "rule_id", "severity", "title", "description", "src_ip", "dst_ip", "protocol")
        }

    def _stats_snapshot(self) -> dict[str, Any]:
        """WebSocket olayları için güncel sayaç özeti."""
        with self._lock:
            return {
                "total_packets": self._packet_counter,
                "protocol_counts": dict(self._protocol_counts),
                "alert_count": self._alert_total,
                "last_dns": self._dns_queries[-1]["query"] if self._dns_queries else "-",
            }

    @staticmethod
    def _packet_capture_time(raw_packet: Any, fallback: float | None) -> float | None:
        """PCAP paketinin yakalanma zamanını (pkt.time) güvenle okur; geçersizse öncekini kullanır."""
        try:
            value = float(raw_packet.time)
        except (AttributeError, TypeError, ValueError):
            return fallback
        if not math.isfinite(value) or value <= 0:
            return fallback
        return value

    def ingest_offline(self, packets: Iterable[Any], source_label: str) -> dict[str, Any]:
        """
        Çevrimdışı bir yakalama dosyasındaki paketleri canlı trafikle BİREBİR aynı yoldan
        (`_record_packet`) geçirir. Mevcut oturum önce temizlenir; halka tampon yalnızca son
        500 paketi tutsa da protokol sayaçları, en çok konuşanlar ve uyarılar dosyanın
        TAMAMINI yansıtır. IDS zaman pencereleri paketlerin kendi zaman damgasıyla işler.

        Raises:
            SnifferStartError(409): Canlı yakalama aktifse veya başka bir dosya işleniyorsa.
        """
        with self._lock:
            if self._is_running:
                raise SnifferStartError(
                    "Canlı paket yakalama aktifken PCAP dosyası yüklenemez. Lütfen önce yakalamayı durdurun.",
                    status_code=409,
                )
            if self._offline_busy:
                raise SnifferStartError(
                    "Başka bir PCAP dosyası şu anda işleniyor. Lütfen bitmesini bekleyin.",
                    status_code=409,
                )
            self._offline_busy = True

        try:
            self.clear()
            label = f"PCAP: {source_label}"
            with self._lock:
                self._source_kind = "pcap"
                self._session_started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self._interface = None
                self._interface_label = label

            packets_total = 0
            packets_parsed = 0
            alert_count = 0
            last_time: float | None = None
            for raw_packet in packets:
                packets_total += 1
                last_time = self._packet_capture_time(raw_packet, last_time)
                result = self._record_packet(raw_packet, capture_time=last_time)
                if result is None:
                    continue
                packets_parsed += 1
                alert_count += len(result[1])

            return {
                "packets_total": packets_total,
                "packets_parsed": packets_parsed,
                "alerts": alert_count,
                "source_label": label,
            }
        finally:
            with self._lock:
                self._offline_busy = False

    def _emit_event(self, payload: dict[str, Any]) -> None:
        """Kayıtlı geri çağrıyı (FastAPI event loop köprüsü) güvenle tetikler."""
        if self._on_event is not None:
            try:
                self._on_event(payload)
            except Exception:
                # WebSocket/kuyruk geçici bir hata verse bile sniffer thread'i düşmemeli
                pass

    def _format_tcp_flags(self, raw_flags: Any) -> str:
        """Scapy TCP bayrak nesnesini (örn. 'SA', 'PA', 'S') okunabilir metne çevirir."""
        flag_str = str(raw_flags)
        labels = [name for code, name in self.TCP_FLAG_MAP if code in flag_str]
        return "-".join(labels) if labels else flag_str

    @staticmethod
    def _extract_safe_payload(raw_bytes: bytes, max_len: int = 200) -> str:
        """
        Şifresiz (düz metin) taşıma yüklerinden ilk 200 karakterlik güvenli metin
        önizlemesi üretir. TLS/HTTPS gibi şifreli ikili (binary) veriler çoğunlukla
        yazdırılamaz baytlar içerdiği için boş döner.
        """
        if not raw_bytes:
            return ""
        sample = raw_bytes[: max_len * 2]
        printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
        if printable / max(len(sample), 1) < 0.70:
            return ""

        decoded = raw_bytes[:max_len].decode("utf-8", errors="replace")
        # Kontrol karakterlerini tek satır okunabilir biçime temizle
        cleaned = "".join(ch if (ch.isprintable() or ch in ("\n", "\t")) else "." for ch in decoded)
        return cleaned.strip()[:max_len]

    def _parse_packet(self, pkt: Any, capture_time: float | None = None) -> dict[str, Any] | None:
        """
        Ham Scapy paketini JSON uyumlu, zenginleştirilmiş sözlüğe ayrıştırır.
        `capture_time` verilirse (PCAP) görünen zaman damgası paketin kendi yakalanma zamanıdır.
        """
        try:
            with self._lock:
                self._packet_counter += 1
                pkt_id = self._packet_counter

            packet_dt = datetime.now()
            if capture_time is not None:
                try:
                    packet_dt = datetime.fromtimestamp(capture_time)
                except (OverflowError, OSError, ValueError):
                    pass
            timestamp = packet_dt.strftime("%H:%M:%S.%f")[:-3]
            length = len(pkt)

            src_mac = pkt[Ether].src if pkt.haslayer(Ether) else ""
            dst_mac = pkt[Ether].dst if pkt.haslayer(Ether) else ""

            src_ip = "-"
            dst_ip = "-"
            src_port: int | None = None
            dst_port: int | None = None
            protocol = "OTHER"
            tcp_flags = ""
            info = ""
            payload_preview = ""
            arp_op: int | None = None
            dns_query = ""
            dns_qr: int | None = None
            icmp_type: int | None = None
            icmp_code: int | None = None
            ttl: int | None = None
            sni: str | None = None
            remote_hostname: str | None = None
            ja3_md5: str | None = None
            ja3_str: str | None = None

            # --- Katman 2: ARP Paketi (IP <-> MAC eşleme protokolü) ---
            if pkt.haslayer(ARP):
                arp = pkt[ARP]
                protocol = "ARP"
                arp_op = int(arp.op)
                src_ip = str(arp.psrc)
                dst_ip = str(arp.pdst)
                src_mac = str(arp.hwsrc)
                dst_mac = str(arp.hwdst)
                if arp_op == 1:
                    info = f"ARP Sorgusu (Who-has): {dst_ip} kimde? (Soran: {src_ip})"
                elif arp_op == 2:
                    info = f"ARP Yanıtı (is-at): {src_ip} -> {src_mac}"
                else:
                    info = f"ARP Op={arp_op}: {src_ip} -> {dst_ip}"

            # --- Katman 3: IPv4 veya IPv6 ---
            else:
                if pkt.haslayer(IP):
                    ip_layer = pkt[IP]
                    src_ip = str(ip_layer.src)
                    dst_ip = str(ip_layer.dst)
                    ttl = int(ip_layer.ttl)
                elif pkt.haslayer(IPv6):
                    ipv6_layer = pkt[IPv6]
                    src_ip = str(ipv6_layer.src)
                    dst_ip = str(ipv6_layer.dst)
                    ttl = int(ipv6_layer.hlim)
                else:
                    src_ip = src_mac or "-"
                    dst_ip = dst_mac or "-"

                raw_bytes = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""

                # --- ICMP (Ping / Ağ Tanılama) ---
                if pkt.haslayer(ICMP):
                    icmp = pkt[ICMP]
                    protocol = "ICMP"
                    icmp_type = int(icmp.type)
                    icmp_code = int(icmp.code)
                    if icmp_type == 8:
                        info = f"ICMP Echo Request (Ping) -> {dst_ip}"
                    elif icmp_type == 0:
                        info = f"ICMP Echo Reply (Pong) <- {src_ip}"
                    elif icmp_type == 3:
                        info = f"ICMP Destination Unreachable (Code {icmp_code})"
                    elif icmp_type == 11:
                        info = f"ICMP Time Exceeded (TTL Doldu)"
                    else:
                        info = f"ICMP Type={icmp_type} Code={icmp_code}"

                # --- TCP (Bağlantı Odaklı Taşıma Katmanı) ---
                elif pkt.haslayer(TCP):
                    tcp = pkt[TCP]
                    src_port = int(tcp.sport)
                    dst_port = int(tcp.dport)
                    tcp_flags = self._format_tcp_flags(tcp.flags)

                    is_http_payload = any(raw_bytes.startswith(sig) for sig in self.HTTP_SIGNATURES)

                    if pkt.haslayer(DNS) or src_port == 53 or dst_port == 53:
                        protocol = "DNS"
                        dns_query, info = self._parse_dns_info(pkt, src_port, dst_port)
                        dns_qr = self._dns_qr_flag(pkt)
                    elif is_http_payload or src_port == 80 or dst_port == 80 or src_port == 8080 or dst_port == 8080:
                        protocol = "HTTP"
                        payload_preview = self._extract_safe_payload(raw_bytes)
                        first_line = payload_preview.splitlines()[0] if payload_preview else ""
                        if first_line and any(first_line.startswith(m) for m in ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "PATCH ", "OPTIONS ", "HTTP/")):
                            info = f"HTTP {first_line[:90]}"
                        else:
                            info = f"HTTP [{tcp_flags}] {src_port} -> {dst_port}"
                    elif src_port == 443 or dst_port == 443:
                        protocol = "HTTPS"
                        info = f"HTTPS (TLS) [{tcp_flags}] -> {dst_port}"
                    else:
                        protocol = "TCP"
                        payload_preview = self._extract_safe_payload(raw_bytes)
                        info = f"TCP {tcp_flags} -> {dst_port}"

                    # Herhangi bir TCP portunda TLS ClientHello SNI kontrolü (yalnızca ilk segment)
                    tcp_payload = raw_bytes
                    if not tcp_payload and not pkt.haslayer(DNS) and tcp.payload:
                        if getattr(tcp.payload, "name", "") != "Padding":
                            try:
                                tcp_payload = bytes(tcp.payload)
                            except Exception:
                                tcp_payload = b""
                    if tcp_payload:
                        detected_sni = extract_sni(tcp_payload)
                        hello = parse_client_hello(tcp_payload)
                        if hello is not None:
                            ja3_str = ja3_string(hello)
                            ja3_md5 = ja3_hash(ja3_str)
                            if not detected_sni:
                                detected_sni = hello.get("sni")
                        if detected_sni:
                            sni = detected_sni
                            payload_preview = ""
                            info = f"TLS ClientHello · sni: {detected_sni}"
                        elif ja3_md5:
                            payload_preview = ""
                            info = f"TLS ClientHello · ja3: {ja3_md5[:12]}"

                # --- UDP (Bağlantısız Hızlı Taşıma Katmanı) ---
                elif pkt.haslayer(UDP):
                    udp = pkt[UDP]
                    src_port = int(udp.sport)
                    dst_port = int(udp.dport)

                    if pkt.haslayer(DNS) or src_port == 53 or dst_port == 53:
                        protocol = "DNS"
                        dns_query, info = self._parse_dns_info(pkt, src_port, dst_port)
                        dns_qr = self._dns_qr_flag(pkt)
                    elif src_port == 443 or dst_port == 443:
                        # QUIC (HTTP/3) trafiği UDP 443 üzerinden akar
                        protocol = "HTTPS"
                        info = f"QUIC / HTTPS (UDP 443) {src_port} -> {dst_port}"
                    else:
                        protocol = "UDP"
                        payload_preview = self._extract_safe_payload(raw_bytes)
                        info = f"UDP {src_port} -> {dst_port} ({length} B)"
                else:
                    info = pkt.summary()[:120]

            # SNI haritasını güncelle ve dış tarafın bilinen alan adını çöz (önce dst, sonra src)
            with self._lock:
                if sni and dst_ip and dst_ip != "-":
                    self._set_hostname_locked(dst_ip, sni, "sni")
                remote_hostname = (
                    self._lookup_hostname_locked(dst_ip)
                    or self._lookup_hostname_locked(src_ip)
                )

            return {
                "id": pkt_id,
                "timestamp": timestamp,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "length": length,
                "tcp_flags": tcp_flags,
                "info": info,
                "payload_preview": payload_preview,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "arp_op": arp_op,
                "dns_query": dns_query,
                "dns_qr": dns_qr,  # 0: sorgu, 1: yanıt, None: DNS değil / ayrıştırılamadı
                "icmp_type": icmp_type,  # 8: Echo Request, 0: Echo Reply, None: ICMP değil
                "icmp_code": icmp_code,
                "ttl": ttl,
                "sni": sni,
                "remote_hostname": remote_hostname,
                "ja3": ja3_md5,
                "ja3_string": ja3_str,
                "has_alert": False,
                "alert_ids": [],
            }
        except Exception:
            return None

    @staticmethod
    def _dns_qr_flag(pkt: Any) -> int | None:
        """DNS başlığındaki QR bitini okur (0 = sorgu, 1 = yanıt)."""
        if not pkt.haslayer(DNS):
            return None
        try:
            return int(pkt[DNS].qr)
        except Exception:
            return None

    @staticmethod
    def _parse_dns_info(pkt: Any, src_port: int | None, dst_port: int | None) -> tuple[str, str]:
        """DNS sorgu ve yanıt alanlarını okunabilir Türkçe özete çevirir."""
        if not pkt.haslayer(DNS):
            return "", f"DNS Trafiği ({src_port} -> {dst_port})"

        dns = pkt[DNS]
        qname = ""
        if pkt.haslayer(DNSQR) and getattr(dns, "qd", None) is not None:
            raw_qname = dns[DNSQR].qname
            if isinstance(raw_qname, bytes):
                qname = raw_qname.decode("utf-8", errors="ignore").rstrip(".")
            else:
                qname = str(raw_qname).rstrip(".")

        # qr == 0: Sorgu (Query), qr == 1: Yanıt (Response)
        if getattr(dns, "qr", 0) == 0:
            return qname, f"DNS Sorgusu: {qname or '(bilinmiyor)'}"

        answers: list[str] = []
        if pkt.haslayer(DNSRR) and getattr(dns, "ancount", 0) > 0:
            try:
                for i in range(min(int(dns.ancount), 3)):
                    rr = dns.an[i]
                    rdata = getattr(rr, "rdata", None)
                    if rdata is not None:
                        answers.append(
                            rdata.decode("utf-8", errors="ignore")
                            if isinstance(rdata, bytes)
                            else str(rdata)
                        )
            except Exception:
                pass

        if answers:
            return qname, f"DNS Yanıtı: {qname} -> {', '.join(answers)}"
        return qname, f"DNS Yanıtı: {qname or '(boş)'}"

    def get_snapshot(self, packet_limit: int = 500, alert_limit: int = 200) -> dict[str, Any]:
        """Yeni bağlanan bir WebSocket istemcisi veya PCAP yüklemesi için güncel tampon ve istatistik anlık görüntüsü."""
        with self._lock:
            return {
                "is_running": self._is_running,
                "interface": self._interface,
                "interface_label": self._interface_label,
                "source_kind": self._source_kind,
                "packets": list(self._packets)[-packet_limit:],
                "alerts": list(self._alerts)[-alert_limit:],
                "stats": {
                    "total_packets": self._packet_counter,
                    "protocol_counts": dict(self._protocol_counts),
                    "alert_count": self._alert_total,
                    "last_dns": self._dns_queries[-1]["query"] if self._dns_queries else "-",
                    "top_talkers": self._talker_counts.most_common(10),
                },
            }

    def get_packets(self) -> list[dict[str, Any]]:
        """Sunucu taraflı filtreleme (`/api/packets`) için tampondaki paketlerin kopyasını döner."""
        with self._lock:
            return list(self._packets)

    def get_raw_packets(self) -> list[Any]:
        """PCAP dışa aktarımı için tampondaki ham Scapy paketlerinin kopyasını döner."""
        with self._lock:
            return list(self._raw_packets)

    def _set_hostname_locked(self, ip: str, hostname: str, source: str) -> None:
        """IP -> alan adı LRU haritasını günceller (kilit çağıran tarafta tutulur)."""
        clean_host = sanitize_hostname(hostname, strip_trailing_dot=False)
        if not ip or ip == "-" or not clean_host:
            return
        self._hostnames[ip] = {"hostname": clean_host, "source": source}
        self._hostnames.move_to_end(ip)
        while len(self._hostnames) > self.MAX_HOSTNAMES:
            self._hostnames.popitem(last=False)

    def _lookup_hostname_locked(self, ip: str | None) -> str | None:
        """LRU haritasında IP için bilinen alan adını döner (kilit çağıran tarafta tutulur)."""
        if not ip or ip == "-":
            return None
        entry = self._hostnames.get(ip)
        if entry is None:
            return None
        self._hostnames.move_to_end(ip)
        return entry.get("hostname")

    def set_hostname(self, ip: str, hostname: str, source: str = "rdns") -> None:
        """IP -> alan adı haritasına thread-safe kayıt ekler (ör. on-demand ters DNS sonucu)."""
        with self._lock:
            self._set_hostname_locked(ip, hostname, source)

    def get_hostname(self, ip: str) -> dict[str, str] | None:
        """Haritada kayıtlı alan adı kaydını (hostname, source) thread-safe döner."""
        with self._lock:
            entry = self._hostnames.get(ip)
            if entry is None:
                return None
            self._hostnames.move_to_end(ip)
            return dict(entry)

    def get_packet_and_raw(self, packet_id: int) -> tuple[dict[str, Any], Any] | None:
        """
        Hizalı `_packets` ve `_raw_packets` tamponlarından verilen kimliğe sahip
        ayrıştırılmış sözlüğü ve ham Scapy paketini döner; tampondan düştüyse None.
        """
        with self._lock:
            for parsed, raw_pkt in zip(self._packets, self._raw_packets):
                if parsed.get("id") == packet_id:
                    return dict(parsed), raw_pkt
            return None

    def get_packet_and_buffer(self, packet_id: int) -> tuple[dict[str, Any], Any, list[Any]] | None:
        """
        Follow Stream için hedef paketi ve tampondaki tüm ham paketlerin tutarlı anlık
        kopyasını tek kilit altında döner; paket tampondan düştüyse None.
        """
        with self._lock:
            for parsed, raw_pkt in zip(self._packets, self._raw_packets):
                if parsed.get("id") == packet_id:
                    return dict(parsed), raw_pkt, list(self._raw_packets)
            return None

    def get_timeline(self) -> dict[str, Any]:
        """
        Oturumun tamamı için saniyelik (veya >600 sn ise birleştirilmiş) paket/sn ve
        bayt/sn zaman serisini döner. Aradaki boş saniyeler 0 ile doldurulur.
        """
        with self._lock:
            buckets = {ts: (cnt[0], cnt[1]) for ts, cnt in self._timeline_buckets.items()}
            source_kind = self._source_kind

        if not buckets:
            return {
                "bucket_seconds": 1,
                "points": [],
                "source": source_kind,
            }

        min_t = min(buckets.keys())
        max_t = max(buckets.keys())
        span = (max_t - min_t) + 1
        bucket_seconds = 1 if span <= 600 else math.ceil(span / 600)
        num_buckets = ((max_t - min_t) // bucket_seconds) + 1

        pkt_sums = [0] * num_buckets
        byte_sums = [0] * num_buckets
        for ts, (pkts, byt) in buckets.items():
            idx = (ts - min_t) // bucket_seconds
            pkt_sums[idx] += pkts
            byte_sums[idx] += byt

        points: list[dict[str, Any]] = []
        for i in range(num_buckets):
            t_val = min_t + (i * bucket_seconds)
            if bucket_seconds == 1:
                pkt_rate: int | float = pkt_sums[i]
                byte_rate: int | float = byte_sums[i]
            else:
                pkt_rate = round(pkt_sums[i] / bucket_seconds, 2)
                byte_rate = round(byte_sums[i] / bucket_seconds, 2)
            points.append({"t": t_val, "packets": pkt_rate, "bytes": byte_rate})

        return {
            "bucket_seconds": bucket_seconds,
            "points": points,
            "source": source_kind,
        }

    def get_files_summary(self) -> dict[str, Any]:
        """Oturum boyunca çıkarılan HTTP dosyalarının listesini ve özetini döner."""
        return self._carver.get_files_summary()

    def get_carved_file(self, file_id: str) -> tuple[dict[str, Any], Path] | None:
        """Çıkarılan dosyanın meta bilgisini ve disk yolunu bellek içi dizinden döner."""
        return self._carver.get_file_record(file_id)

    def get_flows(self, *, sort: str = "bytes", limit: int = 200, q: str = "") -> dict[str, Any]:
        """Zeek `conn.log` tarzı bağlantı akış tablosunu sorgular."""
        return self._flows.query(sort=sort, limit=limit, q=q)

    def get_rules_status(self) -> dict[str, Any]:
        """Harici `rules.yaml` kural özetini, JA3 engelli sayısını ve yükleme hatalarını döner."""
        return self._rule_engine.get_status()

    def reload_rules(self, path: Path | str | None = None) -> dict[str, Any]:
        """Harici `rules.yaml` dosyasını thread-safe biçimde yeniden yükler."""
        return self._rule_engine.reload(path)

    def get_report_data(self) -> dict[str, Any]:
        """Oturum raporu için kaynak, sayaçlar, en çok konuşanlar, akışlar ve TÜM uyarılar."""
        top_flows = self._flows.query(sort="bytes", limit=50)["flows"]
        with self._lock:
            return {
                "source_kind": self._source_kind,
                "source_label": self._interface_label or self._interface,
                "started_at": self._session_started_at,
                "is_running": self._is_running,
                "total_packets": self._packet_counter,
                "protocol_counts": dict(self._protocol_counts),
                "top_talkers": self._talker_counts.most_common(10),
                "alerts": list(self._alert_log),
                "alert_total": self._alert_total,
                "flows": top_flows,
            }

    def get_traffic_summary(self) -> dict[str, Any]:
        """
        Gemini AI sohbet bağlamı (context) için hafızadaki son 500 paketin
        istatistiksel özetini çıkarır. Ham tüm paketleri göndermek yerine
        yoğunlaştırılmış güvenlik özeti göndererek token tasarrufu ve yüksek
        analiz kalitesi sağlar.
        """
        with self._lock:
            packets = list(self._packets)
            alerts = list(self._alerts)
            dns_list = list(self._dns_queries)
            total_captured = self._packet_counter
            total_protocol_counts = dict(self._protocol_counts)
            total_alerts = self._alert_total
            is_running = self._is_running
            source_kind = self._source_kind
            iface_label = self._interface_label or self._interface or "Seçilmedi"

        src_counter: Counter[str] = Counter()
        dst_counter: Counter[str] = Counter()
        pair_counter: Counter[str] = Counter()
        port_counter: Counter[int] = Counter()
        buffer_protocol_counts: Counter[str] = Counter()
        total_bytes = 0

        for p in packets:
            proto = p.get("protocol", "OTHER")
            buffer_protocol_counts[proto] += 1
            total_bytes += int(p.get("length", 0))

            src_ip = p.get("src_ip", "-")
            dst_ip = p.get("dst_ip", "-")
            if src_ip != "-":
                src_counter[src_ip] += 1
            if dst_ip != "-":
                dst_counter[dst_ip] += 1
            if src_ip != "-" and dst_ip != "-":
                pair_counter[f"{src_ip} -> {dst_ip} ({proto})"] += 1

            dst_port = p.get("dst_port")
            if isinstance(dst_port, int):
                port_counter[dst_port] += 1

        # Tekrarları azaltarak son benzersiz DNS sorgularını listele
        unique_dns: list[str] = []
        seen_dns: set[str] = set()
        for entry in reversed(dns_list):
            q = entry.get("query", "")
            if q and q not in seen_dns:
                seen_dns.add(q)
                unique_dns.append(q)
            if len(unique_dns) >= 25:
                break

        recent_alerts_compact = [
            {
                "timestamp": a.get("timestamp"),
                "severity": a.get("severity"),
                "title": a.get("title"),
                "description": a.get("description"),
                "src_ip": a.get("src_ip"),
                "dst_ip": a.get("dst_ip"),
            }
            for a in alerts[-20:]
        ]

        recent_packets_sample = [
            {
                "id": p.get("id"),
                "time": p.get("timestamp"),
                "src": f"{p.get('src_ip')}:{p.get('src_port')}" if p.get("src_port") else p.get("src_ip"),
                "dst": f"{p.get('dst_ip')}:{p.get('dst_port')}" if p.get("dst_port") else p.get("dst_ip"),
                "protocol": p.get("protocol"),
                "flags": p.get("tcp_flags"),
                "info": p.get("info"),
            }
            for p in packets[-15:]
        ]

        return {
            "sniffer_status": "Aktif (Dinliyor)" if is_running else "Durduruldu",
            "capture_source": (
                "Çevrimdışı PCAP dosyası (zaman damgaları dosyadaki yakalama zamanıdır)"
                if source_kind == "pcap"
                else "Canlı ağ yakalama"
            ),
            "active_interface": iface_label,
            "total_captured_packets": total_captured,
            "buffered_packet_count": len(packets),
            "buffered_total_bytes": total_bytes,
            "total_protocol_distribution": total_protocol_counts,
            "recent_500_protocol_distribution": dict(buffer_protocol_counts),
            "top_source_ips": [{"ip": ip, "packets": cnt} for ip, cnt in src_counter.most_common(10)],
            "top_destination_ips": [{"ip": ip, "packets": cnt} for ip, cnt in dst_counter.most_common(10)],
            "top_conversations": [{"flow": flow, "packets": cnt} for flow, cnt in pair_counter.most_common(10)],
            "top_destination_ports": [{"port": port, "packets": cnt} for port, cnt in port_counter.most_common(10)],
            "recent_dns_queries": unique_dns,
            "total_alerts": total_alerts,
            "recent_alerts": recent_alerts_compact,
            "latest_15_packets": recent_packets_sample,
        }
