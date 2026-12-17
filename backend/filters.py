"""
Paket Filtreleme Sorgu Ayrıştırıcısı ve Eşleştiricisi.

Desteklenen yapılandırılmış belirteçler (büyük/küçük harf duyarsız, boşlukla ayrılmış,
tümü VE / AND mantığıyla birleştirilir):
    - proto:tcp|udp|dns|http|https|icmp|arp|quic
    - ip:<adres> veya ip:<CIDR>   (src_ip veya dst_ip ile eşleşir; ör. ip:192.0.2.0/24)
    - port:<n>                    (src_port veya dst_port ile eşleşir; 0-65535)
    - alert:true|false            (paketin IDS uyarısı tetikleyip tetiklemediği)

Bilinen öneklerle başlamayan diğer tüm kelimeler; src/dst IP, port, protokol,
TCP bayrakları, bilgi (info), DNS sorgusu, TLS SNI ve bilinen alan adı
(remote_hostname) alanlarında büyük/küçük harf duyarsız alt metin araması
olarak değerlendirilir.

Geçersiz belirteç değerleri istisna (exception) fırlatmaz; bunun yerine `Filter.errors`
listesinde kullanıcıya gösterilebilir Türkçe hata mesajları döner.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, TypeAlias

IPRule: TypeAlias = (
    ipaddress.IPv4Address
    | ipaddress.IPv6Address
    | ipaddress.IPv4Network
    | ipaddress.IPv6Network
)

ALLOWED_PROTOCOLS: frozenset[str] = frozenset(
    {"tcp", "udp", "dns", "http", "https", "icmp", "arp", "quic"}
)
STRUCTURED_KEYS: frozenset[str] = frozenset({"proto", "ip", "port", "alert"})
_PORT_RE = re.compile(r"^\d+$")


@dataclass(frozen=True)
class Filter:
    """Ayrıştırılmış paket filtresi ve varsa doğrulama hataları."""

    raw: str = ""
    protocols: tuple[str, ...] = ()
    ips: tuple[IPRule, ...] = ()
    ports: tuple[int, ...] = ()
    alerts: tuple[bool, ...] = ()
    terms: tuple[str, ...] = ()
    errors: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        """Sorguda hiç sözdizimi/değer hatası yoksa True döner."""
        return len(self.errors) == 0

    @property
    def is_empty(self) -> bool:
        """Herhangi bir filtre koşulu yoksa True döner."""
        return not (self.protocols or self.ips or self.ports or self.alerts or self.terms)


def parse_query(text: str | None) -> Filter:
    """
    Kullanıcı filtre metnini ayrıştırır ve `Filter` nesnesi döner.
    Hatalı belirteçler istisna fırlatmak yerine `Filter.errors` içine eklenir.
    """
    raw = (text or "").strip()
    if not raw:
        return Filter(raw="")

    protocols: list[str] = []
    ips: list[IPRule] = []
    ports: list[int] = []
    alerts: list[bool] = []
    terms: list[str] = []
    errors: list[str] = []

    for token in raw.split():
        lower_token = token.lower()
        key, sep, value = lower_token.partition(":")

        if sep and key in STRUCTURED_KEYS:
            if key == "proto":
                if not value:
                    errors.append("Geçersiz protokol filtresi: 'proto:' değeri boş olamaz.")
                elif value not in ALLOWED_PROTOCOLS:
                    allowed_str = ", ".join(sorted(ALLOWED_PROTOCOLS))
                    errors.append(
                        f"Geçersiz protokol: '{value}' (desteklenenler: {allowed_str})."
                    )
                else:
                    protocols.append(value)

            elif key == "ip":
                if not value:
                    errors.append("Geçersiz IP filtresi: 'ip:' değeri boş olamaz.")
                else:
                    # Orijinal token'dan IP kısmını al (IPv6 / CIDR doğrulaması için)
                    raw_val = token.split(":", 1)[1]
                    try:
                        if "/" in raw_val:
                            ips.append(ipaddress.ip_network(raw_val, strict=False))
                        else:
                            ips.append(ipaddress.ip_address(raw_val))
                    except ValueError:
                        errors.append(
                            f"Geçersiz IP veya CIDR adresi: '{raw_val}' "
                            "(ör. ip:192.0.2.10 veya ip:192.0.2.0/24)."
                        )

            elif key == "port":
                if not value or not _PORT_RE.match(value):
                    errors.append(
                        f"Geçersiz port numarası: '{value or ''}' (0-65535 arası tam sayı olmalı)."
                    )
                else:
                    port_num = int(value)
                    if 0 <= port_num <= 65535:
                        ports.append(port_num)
                    else:
                        errors.append(
                            f"Port aralığı dışında: '{value}' (0-65535 arası olmalı)."
                        )

            elif key == "alert":
                if value == "true":
                    alerts.append(True)
                elif value == "false":
                    alerts.append(False)
                else:
                    errors.append(
                        f"Geçersiz uyarı değeri: '{value or ''}' ('true' veya 'false' olmalı)."
                    )
        else:
            terms.append(lower_token)

    return Filter(
        raw=raw,
        protocols=tuple(protocols),
        ips=tuple(ips),
        ports=tuple(ports),
        alerts=tuple(alerts),
        terms=tuple(terms),
        errors=errors,
    )


def _parse_packet_ip(
    value: Any,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Paket sözlüğündeki IP alanını güvenli biçimde IP nesnesine çevirir."""
    if not value or not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or stripped == "-":
        return None
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        return None


def _ip_rule_matches(
    rule: IPRule,
    candidates: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...],
) -> bool:
    """Tek bir IP veya CIDR kuralının kaynak/hedef IP'lerden biriyle eşleşip eşleşmediğini kontrol eder."""
    if isinstance(rule, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return any(c.version == rule.version and c in rule for c in candidates)
    return any(c == rule for c in candidates)


def _extract_port(value: Any) -> int | None:
    """Port alanını tamsayıya dönüştürür; yoksa None döner."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and _PORT_RE.match(value.strip()):
        return int(value.strip())
    return None


def _packet_has_alert(packet: dict[str, Any]) -> bool:
    """Paketin en az bir IDS uyarısı tetikleyip tetiklemediğini belirler."""
    if packet.get("has_alert"):
        return True
    alert_ids = packet.get("alert_ids")
    if isinstance(alert_ids, (list, tuple, set)) and len(alert_ids) > 0:
        return True
    return bool(packet.get("alert"))


def _matches_protocol(packet: dict[str, Any], wanted: str) -> bool:
    """Paketin protokol alanını istenen `proto:` belirteciyle karşılaştırır."""
    pkt_proto = str(packet.get("protocol") or "").strip().lower()
    if wanted == "quic":
        if pkt_proto == "quic":
            return True
        info = str(packet.get("info") or "").lower()
        return pkt_proto == "https" and "quic" in info
    return pkt_proto == wanted


def matches(packet_dict: dict[str, Any], flt: Filter) -> bool:
    """
    Ayrıştırılmış bir paket sözlüğünün verilen `Filter` koşullarına uyup uymadığını döner.
    Tüm koşullar VE (AND) mantığıyla değerlendirilir.
    """
    if flt.is_empty:
        return True

    # 1) Protokol belirteçleri
    for wanted_proto in flt.protocols:
        if not _matches_protocol(packet_dict, wanted_proto):
            return False

    # 2) IP / CIDR belirteçleri (src_ip veya dst_ip)
    if flt.ips:
        parsed_ips = tuple(
            addr
            for addr in (
                _parse_packet_ip(packet_dict.get("src_ip")),
                _parse_packet_ip(packet_dict.get("dst_ip")),
            )
            if addr is not None
        )
        if not parsed_ips:
            return False
        for ip_rule in flt.ips:
            if not _ip_rule_matches(ip_rule, parsed_ips):
                return False

    # 3) Port belirteçleri (src_port veya dst_port)
    if flt.ports:
        src_port = _extract_port(packet_dict.get("src_port"))
        dst_port = _extract_port(packet_dict.get("dst_port"))
        for wanted_port in flt.ports:
            if wanted_port != src_port and wanted_port != dst_port:
                return False

    # 4) Uyarı durumu belirteçleri (alert:true | alert:false)
    if flt.alerts:
        has_alert = _packet_has_alert(packet_dict)
        for wanted_alert in flt.alerts:
            if has_alert is not wanted_alert:
                return False

    # 5) Serbest metin kelimeleri (büyük/küçük harf duyarsız alt metin)
    if flt.terms:
        src_ip = packet_dict.get("src_ip")
        dst_ip = packet_dict.get("dst_ip")
        src_port = packet_dict.get("src_port")
        dst_port = packet_dict.get("dst_port")

        parts: list[str] = []
        for field_val in (
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            packet_dict.get("protocol"),
            packet_dict.get("info"),
            packet_dict.get("tcp_flags"),
            packet_dict.get("dns_query"),
            packet_dict.get("sni"),
            packet_dict.get("remote_hostname"),
            packet_dict.get("ja3"),
        ):
            if field_val is not None and field_val != "":
                parts.append(str(field_val))

        if src_ip and src_port is not None:
            parts.append(f"{src_ip}:{src_port}")
        if dst_ip and dst_port is not None:
            parts.append(f"{dst_ip}:{dst_port}")

        haystack = " ".join(parts).lower()
        for term in flt.terms:
            if term not in haystack:
                return False

    return True
