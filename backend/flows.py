"""
Zeek `conn.log` Tarzı Bağlantı Özeti Tablosu (FlowTable).

Bilgisayar Ağları ve SOC Analitiği Notu:
    Paket bazlı görünüm yerine akış (flow) bazlı özet; hangi uç noktanın hangi
    servise ne kadar veri gönderdiğini, bağlantının nasıl sonuçlandığını (Zeek
    `conn_state` kodları) ve olası veri sızıntısı (yüksek giden bayt oranı)
    belirtilerini tek bakışta görmeyi sağlar.

    Akış tablosu oturumun tamamını (halka tamponun dışına düşen paketler dahil)
    artımlı olarak toplar, en fazla 20.000 akışla sınırlıdır ve oturum
    temizlendiğinde / yeni PCAP yüklendiğinde sıfırlanır.
"""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

MAX_FLOWS: int = 20_000
MAX_FLOWS_LIMIT: int = 1000

_WELL_KNOWN_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    80: "http",
    110: "pop3",
    123: "ntp",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "tls",
    445: "smb",
    587: "smtp",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    6379: "redis",
    6667: "irc",
    8080: "http",
    8443: "tls",
}


def _normalize_proto(parsed: dict[str, Any], transport: str | None = None) -> str:
    """Ayrıştırılmış paket sözlüğünden Zeek tarzı taşıma/ağ protokolünü belirler."""
    if transport:
        t = transport.strip().lower()
        if t in ("tcp", "udp", "icmp", "arp"):
            return t

    proto = str(parsed.get("protocol") or "").strip().upper()
    if proto == "ARP":
        return "arp"
    if proto == "ICMP":
        return "icmp"
    if proto == "TCP":
        return "tcp"
    if proto == "UDP":
        return "udp"
    if proto == "HTTP":
        return "tcp"
    if proto == "HTTPS":
        info = str(parsed.get("info") or "").lower()
        return "udp" if "quic" in info else "tcp"
    if proto == "DNS":
        return "tcp" if parsed.get("tcp_flags") else "udp"
    return "other"


def _guess_service(
    proto: str,
    orig_p: int | None,
    resp_p: int | None,
    parsed: dict[str, Any],
) -> str:
    """Port numaraları, SNI ve protokol etiketinden basit servis adı tahmin eder."""
    if proto not in ("tcp", "udp"):
        return "-"

    pkt_proto = str(parsed.get("protocol") or "").upper()
    if parsed.get("sni"):
        return "tls"
    if pkt_proto == "HTTP":
        return "http"
    if pkt_proto == "DNS":
        return "dns"
    if pkt_proto == "HTTPS":
        return "quic" if proto == "udp" else "tls"

    for port in (resp_p, orig_p):
        if isinstance(port, int) and port in _WELL_KNOWN_SERVICES:
            svc = _WELL_KNOWN_SERVICES[port]
            if port == 443 and proto == "udp":
                return "quic"
            return svc

    return "-"


def _parse_tcp_flag_set(flags_text: Any) -> set[str]:
    """`SYN-ACK`, `FIN-ACK` veya Scapy bayrak harflerini küme olarak çözümler."""
    raw = str(flags_text or "").strip().upper()
    if not raw:
        return set()
    if "-" in raw or raw in ("SYN", "ACK", "FIN", "RST", "PSH", "URG"):
        return {part.strip() for part in raw.split("-") if part.strip()}
    # Kısa Scapy harfleri ("S", "SA", "FA", "R", ...)
    mapping = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH", "U": "URG"}
    return {mapping[ch] for ch in raw if ch in mapping}


@dataclass
class _FlowRecord:
    """Bellekte tutulan tekil bağlantı özeti kaydı."""

    uid: str
    ts: float
    last_ts: float
    proto: str
    service: str
    orig_h: str
    orig_p: int | None
    resp_h: str
    resp_p: int | None
    orig_pkts: int = 0
    resp_pkts: int = 0
    orig_bytes: int = 0
    resp_bytes: int = 0
    hostname: str = ""
    alerts: int = 0

    # Basitleştirilmiş Zeek TCP durum makinesi bayrakları
    orig_syn: bool = False
    resp_syn_ack: bool = False
    orig_fin: bool = False
    resp_fin: bool = False
    orig_rst: bool = False
    resp_rst: bool = False

    def compute_conn_state(self) -> str:
        """Basitleştirilmiş Zeek conn_state kodunu hesaplar."""
        if self.proto != "tcp":
            return "-"
        if self.orig_fin and self.resp_fin:
            return "SF"
        if self.orig_syn and not self.resp_syn_ack and self.resp_rst:
            return "REJ"
        if self.orig_rst:
            return "RSTO"
        if self.resp_rst:
            return "RSTR"
        if self.orig_syn and self.resp_syn_ack:
            return "S1"
        if self.orig_syn and self.resp_pkts == 0:
            return "S0"
        return "OTH"

    def to_dict(self) -> dict[str, Any]:
        duration = max(0.0, round(self.last_ts - self.ts, 3))
        return {
            "uid": self.uid,
            "ts": self.ts,
            "last_ts": self.last_ts,
            "duration": duration,
            "proto": self.proto,
            "service": self.service,
            "orig_h": self.orig_h,
            "orig_p": self.orig_p,
            "resp_h": self.resp_h,
            "resp_p": self.resp_p,
            "orig_pkts": self.orig_pkts,
            "resp_pkts": self.resp_pkts,
            "orig_bytes": self.orig_bytes,
            "resp_bytes": self.resp_bytes,
            "conn_state": self.compute_conn_state(),
            "hostname": self.hostname,
            "alerts": self.alerts,
        }


class FlowTable:
    """
    Her yakalanan paketi artımlı olarak Zeek `conn.log` tarzı bağlantı kayıtlarına
    toplayan sınırlı (varsayılan 20.000 akış) ve thread-safe akış tablosu.
    """

    def __init__(self, max_flows: int = MAX_FLOWS) -> None:
        self._max_flows = max(1, int(max_flows))
        self._lock = threading.Lock()
        self._flows: OrderedDict[Any, _FlowRecord] = OrderedDict()
        self._uid_counter: int = 0

    def clear(self) -> None:
        """Tüm akış kayıtlarını ve sayaçları sıfırlar."""
        with self._lock:
            self._flows.clear()
            self._uid_counter = 0

    def update(
        self,
        parsed: dict[str, Any],
        capture_time: float | None = None,
        *,
        alert_count: int = 0,
        transport: str | None = None,
    ) -> dict[str, Any]:
        """Tek bir ayrıştırılmış paketi ilgili akış kaydına işler."""
        proto = _normalize_proto(parsed, transport=transport)
        src_ip = str(parsed.get("src_ip") or "-")
        dst_ip = str(parsed.get("dst_ip") or "-")
        pkt_len = max(0, int(parsed.get("length") or 0))

        if proto in ("tcp", "udp"):
            raw_sp = parsed.get("src_port")
            raw_dp = parsed.get("dst_port")
            src_port = int(raw_sp) if isinstance(raw_sp, int) and not isinstance(raw_sp, bool) else None
            dst_port = int(raw_dp) if isinstance(raw_dp, int) and not isinstance(raw_dp, bool) else None
            ep_a = (src_ip, src_port if src_port is not None else -1)
            ep_b = (dst_ip, dst_port if dst_port is not None else -1)
            key = (proto, (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a))
        else:
            src_port = None
            dst_port = None
            key = (proto, (src_ip, dst_ip) if src_ip <= dst_ip else (dst_ip, src_ip))

        now = (
            float(capture_time)
            if (capture_time is not None and math.isfinite(capture_time) and capture_time > 0)
            else time.time()
        )
        flags = _parse_tcp_flag_set(parsed.get("tcp_flags")) if proto == "tcp" else set()
        sni_or_host = str(parsed.get("sni") or parsed.get("remote_hostname") or "").strip()

        with self._lock:

            rec = self._flows.get(key)
            if rec is None:
                if len(self._flows) >= self._max_flows:
                    self._evict_oldest_locked()
                self._uid_counter += 1
                service = _guess_service(proto, src_port, dst_port, parsed)
                rec = _FlowRecord(
                    uid=f"C{self._uid_counter}",
                    ts=now,
                    last_ts=now,
                    proto=proto,
                    service=service,
                    orig_h=src_ip,
                    orig_p=src_port,
                    resp_h=dst_ip,
                    resp_p=dst_port,
                    hostname=sni_or_host,
                )
                self._flows[key] = rec
            else:
                if now < rec.ts:
                    rec.ts = now
                if now > rec.last_ts:
                    rec.last_ts = now
                self._flows.move_to_end(key)

            # Yön belirleme: başlatıcı (originator) mı yoksa yanıtlayıcı (responder) mı?
            if proto in ("tcp", "udp"):
                is_orig = (src_ip == rec.orig_h and src_port == rec.orig_p)
            else:
                is_orig = (src_ip == rec.orig_h)

            if is_orig:
                rec.orig_pkts += 1
                rec.orig_bytes += pkt_len
            else:
                rec.resp_pkts += 1
                rec.resp_bytes += pkt_len

            if alert_count > 0:
                rec.alerts += int(alert_count)

            # Servis ve alan adı zenginleştirmesi
            if rec.service == "-":
                guessed = _guess_service(proto, rec.orig_p, rec.resp_p, parsed)
                if guessed != "-":
                    rec.service = guessed
            elif parsed.get("sni") and rec.service != "tls":
                rec.service = "tls"

            if parsed.get("sni"):
                rec.hostname = str(parsed["sni"])
            elif not rec.hostname and sni_or_host:
                rec.hostname = sni_or_host

            # TCP durum makinesi güncellemesi
            if proto == "tcp" and flags:
                has_syn = "SYN" in flags
                has_ack = "ACK" in flags
                has_fin = "FIN" in flags
                has_rst = "RST" in flags

                if is_orig:
                    if has_syn and not has_ack:
                        rec.orig_syn = True
                    if has_fin:
                        rec.orig_fin = True
                    if has_rst:
                        rec.orig_rst = True
                else:
                    if has_syn and has_ack:
                        rec.resp_syn_ack = True
                    if has_fin:
                        rec.resp_fin = True
                    if has_rst:
                        rec.resp_rst = True

            return rec.to_dict()

    def _evict_oldest_locked(self) -> None:
        """
        En uzun süredir güncellenmeyen akışı çıkarır (kilit tutulurken çağrılır). Sözlük her
        güncellemede move_to_end ile sıralı tutulduğu için O(1); tam tarama yapılmaz.
        """
        if self._flows:
            self._flows.popitem(last=False)

    def query(
        self,
        *,
        sort: str = "bytes",
        limit: int = 200,
        q: str = "",
    ) -> dict[str, Any]:
        """
        Akış tablosunu arama filtresi ve sıralama ölçütüne göre sorgular.

        Args:
            sort: "bytes" | "packets" | "duration" | "start"
            limit: En fazla döndürülecek akış sayısı (1..1000)
            q: IP, port, protokol, servis veya alan adı üzerinde büyük/küçük harf duyarsız alt metin
        """
        capped_limit = max(1, min(int(limit), MAX_FLOWS_LIMIT))
        needle = (q or "").strip().lower()

        with self._lock:
            records = [rec.to_dict() for rec in self._flows.values()]

        if needle:
            filtered: list[dict[str, Any]] = []
            for item in records:
                orig_ep = (
                    f"{item['orig_h']}:{item['orig_p']}"
                    if item["orig_p"] is not None
                    else item["orig_h"]
                )
                resp_ep = (
                    f"{item['resp_h']}:{item['resp_p']}"
                    if item["resp_p"] is not None
                    else item["resp_h"]
                )
                haystack = " ".join(
                    (
                        item["uid"],
                        item["proto"],
                        item["service"],
                        orig_ep,
                        resp_ep,
                        item["hostname"],
                        item["conn_state"],
                    )
                ).lower()
                if needle in haystack:
                    filtered.append(item)
            records = filtered

        sort_key = (sort or "bytes").strip().lower()
        if sort_key == "packets":
            records.sort(key=lambda r: (-(r["orig_pkts"] + r["resp_pkts"]), -r["last_ts"]))
        elif sort_key == "duration":
            records.sort(key=lambda r: (-r["duration"], -r["last_ts"]))
        elif sort_key == "start":
            records.sort(key=lambda r: (-r["ts"], r["uid"]))
        else:
            # Varsayılan: toplam bayta göre azalan
            records.sort(key=lambda r: (-(r["orig_bytes"] + r["resp_bytes"]), -r["last_ts"]))

        return {
            "flows": records[:capped_limit],
            "total": len(records),
        }
