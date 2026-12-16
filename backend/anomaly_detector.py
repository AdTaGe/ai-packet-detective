"""
Kural Tabanlı Anomali ve Tehdit Tespit Motoru (IDS - Intrusion Detection System).

Bilgisayar Ağları ve Siber Güvenlik Notu:
    Bir IDS (Saldırı Tespit Sistemi) iki temel yaklaşımla çalışabilir:
    1) İmza/Kural Tabanlı (Signature/Rule-Based): Bilinen saldırı örüntülerini
       (port taraması, şifresiz parola iletimi, bilinen zararlı portlar vb.) arar.
    2) Anomali/Davranış Tabanlı: Normal ağ davranışından sapmaları tespit eder.

Bu modül, yakalanan her paketi 4 temel güvenlik kuralından geçirir ve aynı
uyarının arayüzü kilitleyecek şekilde sürekli tekrarlanmasını (alert fatigue /
uyarı spam'i) engellemek için kısa süreli bastırma (cooldown) uygular.
"""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from datetime import datetime
from typing import Any


class AnomalyDetector:
    """Yakalanan ağ paketleri üzerinde 4 temel güvenlik kuralını işleten motor."""

    # Kural 1: Şifresiz HTTP trafiğinde hassas bilgi sızıntısını gösteren anahtar kelimeler.
    # Regex ile kelime sınırlarına/yaygın form alanlarına bakarak yanlış pozitifleri azaltıyoruz.
    SENSITIVE_PATTERN = re.compile(
        r"\b(password|passwd|pwd|user|username|login|token|auth|authorization|secret|api_key|apikey)\b",
        re.IGNORECASE,
    )

    # Kural 2: SYN port taraması tespit eşikleri
    # Aynı kaynak IP, 5 saniye içinde 15'ten fazla FARKLI hedef porta SYN gönderirse tarama sayılır.
    SYN_WINDOW_SECONDS: float = 5.0
    SYN_PORT_THRESHOLD: int = 15

    # Kural 3: ARP tablosunda IP -> MAC değişimini takip etme süresi (saniye)
    ARP_WINDOW_SECONDS: float = 120.0

    # Kural 4: Güvensiz (şifresiz eski protokoller) ve bilinen zararlı/ters kabuk portları
    RISKY_PORTS: dict[int, str] = {
        21: "FTP (Şifresiz Dosya Transferi)",
        23: "Telnet (Şifresiz Uzak Erişim)",
        1337: "Yaygın Arka Kapı / Elite Portu (1337)",
        4444: "Metasploit / Ters Kabuk (Reverse Shell) Portu (4444)",
        6667: "IRC / Botnet Komuta-Kontrol (C2) Portu (6667)",
    }

    def __init__(self, cooldown_seconds: float = 15.0) -> None:
        """
        Args:
            cooldown_seconds: Aynı kural ve aynı kaynak/hedef kombinasyonu için
                yeni bir uyarı üretilmeden önce beklenecek bastırma süresi (saniye).
        """
        self.cooldown_seconds = cooldown_seconds
        self._lock = threading.Lock()
        self._alert_counter: int = 0

        # Cooldown takibi: (kural_id, benzersiz_anahtar) -> son_uyari_zamani
        self._cooldowns: dict[tuple[Any, ...], float] = {}

        # SYN taraması takibi: src_ip -> deque[(zaman_damgasi, dst_port)]
        self._syn_tracker: dict[str, deque[tuple[float, int]]] = {}

        # ARP zehirlenmesi takibi: ip_adresi -> (mac_adresi, son_gorulme_zamani)
        self._arp_table: dict[str, tuple[str, float]] = {}

        # Bellek temizliği için son temizleme zamanı
        self._last_cleanup: float = time.monotonic()

    def reset(self) -> None:
        """İç sayaçları ve takip tablolarını temizler (ör. kullanıcı ekranı temizlediğinde)."""
        with self._lock:
            self._alert_counter = 0
            self._cooldowns.clear()
            self._syn_tracker.clear()
            self._arp_table.clear()
            self._last_cleanup = time.monotonic()

    def analyze(self, packet: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Ayrıştırılmış tek bir paketi tüm güvenlik kurallarından geçirir.

        Args:
            packet: sniffer.py tarafından üretilen paket sözlüğü.

        Returns:
            Tetiklenen güvenlik uyarılarının listesi (uyarı yoksa boş liste).
        """
        now = time.monotonic()
        alerts: list[dict[str, Any]] = []

        with self._lock:
            # Uzun süreli çalışmada bellek şişmesini önlemek için periyodik temizlik
            if now - self._last_cleanup > 30.0:
                self._cleanup_stale_state(now)
                self._last_cleanup = now

            # --- KURAL 1: Şifresiz Veri / Kimlik Bilgisi Uyarısı (Cleartext HTTP) ---
            alert = self._check_cleartext_http(packet, now)
            if alert:
                alerts.append(alert)

            # --- KURAL 2: Port Taraması Tespiti (SYN Scan) ---
            alert = self._check_syn_scan(packet, now)
            if alert:
                alerts.append(alert)

            # --- KURAL 3: ARP Spoofing (Ortadaki Adam) Şüphesi ---
            alert = self._check_arp_spoofing(packet, now)
            if alert:
                alerts.append(alert)

            # --- KURAL 4: Şüpheli / Bilinen Riskli Port Kullanımı ---
            alert = self._check_risky_ports(packet, now)
            if alert:
                alerts.append(alert)

        return alerts

    def _can_alert(self, key: tuple[Any, ...], now: float) -> bool:
        """
        Tekrar bastırma (cooldown) kontrolü.
        Aynı uyarı kısa süre önce zaten üretildiyse False döner.
        """
        last_sent = self._cooldowns.get(key)
        if last_sent is not None and (now - last_sent) < self.cooldown_seconds:
            return False
        self._cooldowns[key] = now
        return True

    def _build_alert(
        self,
        rule_id: str,
        severity: str,
        title: str,
        description: str,
        packet: dict[str, Any],
    ) -> dict[str, Any]:
        """Standart yapıda bir uyarı (alert) nesnesi oluşturur."""
        self._alert_counter += 1
        # Uyarı kartında "AI'a Sor" butonuna basıldığında paketin detayı kaybolmasın diye
        # paketin hafif bir kopyasını uyarı içine ekliyoruz.
        packet_snapshot = {
            "id": packet.get("id"),
            "timestamp": packet.get("timestamp"),
            "src_ip": packet.get("src_ip"),
            "dst_ip": packet.get("dst_ip"),
            "src_port": packet.get("src_port"),
            "dst_port": packet.get("dst_port"),
            "protocol": packet.get("protocol"),
            "length": packet.get("length"),
            "tcp_flags": packet.get("tcp_flags"),
            "info": packet.get("info"),
            "payload_preview": packet.get("payload_preview"),
            "src_mac": packet.get("src_mac"),
            "dst_mac": packet.get("dst_mac"),
        }
        return {
            "id": self._alert_counter,
            "timestamp": packet.get("timestamp") or datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "rule_id": rule_id,
            "severity": severity,  # "critical" | "high" | "medium"
            "title": title,
            "description": description,
            "src_ip": packet.get("src_ip", "-"),
            "dst_ip": packet.get("dst_ip", "-"),
            "protocol": packet.get("protocol", "OTHER"),
            "packet_id": packet.get("id"),
            "packet_snapshot": packet_snapshot,
        }

    def _check_cleartext_http(self, packet: dict[str, Any], now: float) -> dict[str, Any] | None:
        """
        Kural 1: Port 80 (HTTP) üzerinden şifrelenmeden gönderilen hassas anahtar kelimeleri yakalar.
        HTTPS (443) TLS ile şifreli olduğu için burada düz metin görünmez; ancak HTTP (80)
        ağdaki herkes tarafından (Wireshark vb. ile) okunabilir.
        """
        is_http = (
            packet.get("protocol") == "HTTP"
            or packet.get("dst_port") == 80
            or packet.get("src_port") == 80
        )
        if not is_http:
            return None

        text_to_scan = f"{packet.get('info', '')} {packet.get('payload_preview', '')}"
        if not text_to_scan.strip():
            return None

        matches = self.SENSITIVE_PATTERN.findall(text_to_scan)
        if not matches:
            return None

        src_ip = packet.get("src_ip", "?")
        dst_ip = packet.get("dst_ip", "?")
        unique_keywords = sorted({m.lower() for m in matches})
        cooldown_key = ("cleartext_http", src_ip, dst_ip, tuple(unique_keywords))

        if not self._can_alert(cooldown_key, now):
            return None

        kw_list = ", ".join(unique_keywords[:5])
        return self._build_alert(
            rule_id="cleartext_http",
            severity="high",
            title="Yüksek Risk: Şifresiz Hassas Veri İletimi",
            description=(
                f"{src_ip} -> {dst_ip} (Port 80/HTTP) trafiğinde şifrelenmemiş "
                f"hassas anahtar kelime(ler) tespit edildi: [{kw_list}]. "
                "Bu veriler ağ dinleyicileri tarafından düz metin olarak okunabilir."
            ),
            packet=packet,
        )

    def _check_syn_scan(self, packet: dict[str, Any], now: float) -> dict[str, Any] | None:
        """
        Kural 2: TCP SYN Taraması (Nmap -sS benzeri) tespiti.
        TCP 3-yollu el sıkışmanın (Three-Way Handshake) ilk adımı olan saf SYN paketleri,
        kısa sürede çok sayıda farklı hedef porta gönderiliyorsa bu genellikle port taramasıdır.
        """
        if packet.get("tcp_flags") != "SYN":
            return None

        src_ip = packet.get("src_ip")
        dst_port = packet.get("dst_port")
        if not src_ip or dst_port is None:
            return None

        history = self._syn_tracker.setdefault(src_ip, deque())
        history.append((now, int(dst_port)))

        # Kayan zaman penceresi (Sliding Window): 5 saniyeden eski kayıtları pencereden at
        cutoff = now - self.SYN_WINDOW_SECONDS
        while history and history[0][0] < cutoff:
            history.popleft()

        distinct_ports = {port for _, port in history}
        if len(distinct_ports) <= self.SYN_PORT_THRESHOLD:
            return None

        cooldown_key = ("syn_scan", src_ip)
        if not self._can_alert(cooldown_key, now):
            return None

        sample_ports = ", ".join(str(p) for p in sorted(distinct_ports)[:8])
        return self._build_alert(
            rule_id="syn_scan",
            severity="critical",
            title="Kritik: Olası Port Taraması (SYN Scan)",
            description=(
                f"{src_ip} adresi son {int(self.SYN_WINDOW_SECONDS)} saniye içinde "
                f"{len(distinct_ports)} farklı hedef porta SYN paketi gönderdi "
                f"(Örnek portlar: {sample_ports}...). Bu durum aktif bir keşif/port taramasına işaret eder."
            ),
            packet=packet,
        )

    def _check_arp_spoofing(self, packet: dict[str, Any], now: float) -> dict[str, Any] | None:
        """
        Kural 3: ARP Spoofing / ARP Zehirlenmesi (MITM - Ortadaki Adam) şüphesi.
        ARP protokolü kimlik doğrulama içermez. Saldırgan, ağ geçidinin (router) IP adresini
        kendi MAC adresiyle eşleştiren sahte ARP Reply (op=2) paketleri yayınlayarak
        trafiği kendi üzerinden geçirebilir.
        """
        if packet.get("protocol") != "ARP":
            return None

        # Sadece ARP Reply (is-at, op == 2) paketlerini kontrol ediyoruz
        if packet.get("arp_op") != 2:
            return None

        src_ip = packet.get("src_ip")
        src_mac = (packet.get("src_mac") or "").lower()
        if not src_ip or not src_mac or src_ip == "0.0.0.0":
            return None

        existing = self._arp_table.get(src_ip)
        self._arp_table[src_ip] = (src_mac, now)

        if existing is None:
            return None

        prev_mac, prev_time = existing
        # Aynı IP için kısa süre içinde farklı bir MAC adresi yanıt verdiyse uyar
        if prev_mac != src_mac and (now - prev_time) <= self.ARP_WINDOW_SECONDS:
            cooldown_key = ("arp_spoofing", src_ip, prev_mac, src_mac)
            if not self._can_alert(cooldown_key, now):
                return None

            return self._build_alert(
                rule_id="arp_spoofing",
                severity="critical",
                title="Kritik: ARP Zehirlenmesi Şüphesi",
                description=(
                    f"{src_ip} IP adresi için kısa süre içinde MAC adresi değişikliği görüldü: "
                    f"{prev_mac} -> {src_mac}. Yerel ağda ARP Spoofing (Ortadaki Adam / MITM) "
                    "saldırısı gerçekleşiyor olabilir."
                ),
                packet=packet,
            )

        return None

    def _check_risky_ports(self, packet: dict[str, Any], now: float) -> dict[str, Any] | None:
        """
        Kural 4: Güvensiz eski protokoller (Telnet 23, FTP 21) veya zararlı yazılımların
        sık kullandığı ters kabuk / C2 portlarına (4444, 1337, 6667) yapılan bağlantılar.
        """
        dst_port = packet.get("dst_port")
        src_port = packet.get("src_port")

        matched_port: int | None = None
        if isinstance(dst_port, int) and dst_port in self.RISKY_PORTS:
            matched_port = dst_port
        elif isinstance(src_port, int) and src_port in self.RISKY_PORTS:
            matched_port = src_port

        if matched_port is None:
            return None

        src_ip = packet.get("src_ip", "?")
        dst_ip = packet.get("dst_ip", "?")
        cooldown_key = ("risky_port", src_ip, dst_ip, matched_port)
        if not self._can_alert(cooldown_key, now):
            return None

        port_meaning = self.RISKY_PORTS[matched_port]
        return self._build_alert(
            rule_id="risky_port",
            severity="medium",
            title="Orta Risk: Güvensiz veya Şüpheli Port Trafiği",
            description=(
                f"{src_ip} <-> {dst_ip} arasında riskli port {matched_port} tespit edildi: "
                f"{port_meaning}. Bu bağlantının yetkili bir servis olup olmadığını doğrulayın."
            ),
            packet=packet,
        )

    def _cleanup_stale_state(self, now: float) -> None:
        """Süresi dolmuş cooldown, SYN ve ARP takip kayıtlarını bellekten temizler."""
        expired_cooldowns = [
            key for key, ts in self._cooldowns.items() if (now - ts) > self.cooldown_seconds * 2
        ]
        for key in expired_cooldowns:
            self._cooldowns.pop(key, None)

        syn_cutoff = now - self.SYN_WINDOW_SECONDS
        empty_syn_ips: list[str] = []
        for ip, hist in self._syn_tracker.items():
            while hist and hist[0][0] < syn_cutoff:
                hist.popleft()
            if not hist:
                empty_syn_ips.append(ip)
        for ip in empty_syn_ips:
            self._syn_tracker.pop(ip, None)

        arp_cutoff = now - (self.ARP_WINDOW_SECONDS * 2)
        expired_arps = [ip for ip, (_, ts) in self._arp_table.items() if ts < arp_cutoff]
        for ip in expired_arps:
            self._arp_table.pop(ip, None)
