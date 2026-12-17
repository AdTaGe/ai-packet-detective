"""
Saf Paket Ayrıştırma, TLS SNI Çıkarma, Katman İnceleme, Hex Dökümü ve Akış Yeniden Kurma.

Bu modül tamamen saf (durumsuz / sniffer'dan bağımsız) işlevler içerir:
    - `sanitize_hostname`: SNI ve ters DNS (PTR) adları için güvenli ASCII alan adı doğrulaması.
    - `extract_sni`: TLS ClientHello kaydından SNI (Server Name Indication) alan adını
      `scapy.layers.tls` bağımlılığı olmadan elle sınır-kontrollü olarak okur.
    - `dissect_layers`: Ham Scapy paketinin OSI katmanlarını ve alanlarını güvenli kısa
      metinlere çevirir (Paket İnceleyici çekmecesi için).
    - `hex_dump`: Ham baytları Wireshark tarzı 16 baytlık Hex + ASCII satırlarına dönüştürür.
    - `reconstruct_stream`: Tampondaki ham paketlerden bir TCP veya UDP konuşmasının
      istemci/sunucu yük akışını yeniden kurar (Follow Stream).

Güvenlik Notu:
    Tüm ağ paket verisi saldırgan kontrolünde kabul edilir. Her uzunluk alanı sınır
    kontrolünden geçirilir; bozuk veya kesik paketlerde hiçbir ayrıştırıcı istisna
    fırlatmaz (None veya kısmi/boş sonuç döner).
"""

from __future__ import annotations

import re
from typing import Any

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
        Padding,
        Raw,
    )
    from scapy.packet import NoPayload  # type: ignore[import-untyped]

    SCAPY_PARSER_AVAILABLE = True
except Exception:  # pragma: no cover - ortam bağımlı
    ARP = DNS = DNSQR = DNSRR = ICMP = IP = TCP = UDP = Ether = IPv6 = Padding = Raw = None
    NoPayload = type(None)
    SCAPY_PARSER_AVAILABLE = False

# Yalnızca makul ASCII alan adı karakterleri (harf, rakam, '-', '.', '_')
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")

# Follow Stream varsayılan toplam yük üst sınırı (256 KB)
DEFAULT_STREAM_MAX_BYTES = 256 * 1024

# DNS sorgu/yanıt kayıtları için inceleyici üst sınırı
MAX_DNS_RECORDS = 20

# Yaygın DNS kayıt türleri (okunabilir gösterim için)
_DNS_TYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

_ARP_OP_NAMES: dict[int, str] = {
    1: "who-has",
    2: "is-at",
}


def sanitize_hostname(raw_name: str | None, *, strip_trailing_dot: bool = False) -> str | None:
    """
    SNI veya ters DNS çıktısını doğrular: yalnızca ASCII harf, rakam, '-', '.', '_'
    içeren 1..253 uzunluğunda makul alan adlarını küçük harfe çevirip döner; aksi halde None.
    """
    if not raw_name or not isinstance(raw_name, str):
        return None
    name = raw_name.rstrip(".") if strip_trailing_dot else raw_name
    if not name or len(name) > 253:
        return None
    if not _HOSTNAME_RE.match(name):
        return None
    if name.startswith(".") or name.endswith(".") or ".." in name:
        return None
    lowered = name.lower()
    labels = lowered.split(".")
    if any(not (1 <= len(lbl) <= 63) for lbl in labels):
        return None
    if not any(ch.isalnum() for ch in lowered):
        return None
    return lowered


def extract_sni(payload: bytes) -> str | None:
    """
    Ham TCP yükünden TLS ClientHello içindeki SNI (Server Name Indication) alan adını çıkarır.

    `scapy.layers.tls` kullanmaz; TLS kayıt ve el sıkışma başlıklarını bayt bayt
    sınır kontrolüyle ayrıştırır. Bozuk, kesik veya TLS olmayan veride asla hata fırlatmaz.
    """
    # shortcut: SNI is read from the first TCP segment only; a split ClientHello is not reassembled, so an SNI that falls past the first segment is missed.
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        return None
    buf = bytes(payload)
    total_len = len(buf)
    if total_len < 5:
        return None

    # TLS Kayıt Başlığı (5 bayt): content_type(1) + version(2) + length(2)
    if buf[0] != 0x16:  # Handshake
        return None
    if buf[1] != 0x03:  # SSL 3.0 / TLS 1.x kayıt sürümü
        return None
    rec_len = int.from_bytes(buf[3:5], "big")
    if rec_len < 4 or total_len < 9:
        return None
    # Büyük ClientHello'lar (ör. post-quantum key share, ~1.8 KB) birden çok segmente bölünür;
    # SNI genelde ilk segmenttedir, bu yüzden sınırları eldeki bayta kısarak okuruz.
    record_end = min(5 + rec_len, total_len)

    # El Sıkışma Başlığı (4 bayt): handshake_type(1) + length(3)
    if buf[5] != 0x01:  # ClientHello
        return None
    hs_len = int.from_bytes(buf[6:9], "big")
    if 9 + hs_len > 5 + rec_len:
        return None
    hs_end = min(9 + hs_len, record_end)

    # ClientHello gövdesi: version(2) + random(32)
    pos = 9 + 2 + 32
    if pos > hs_end:
        return None

    # session_id (1 bayt uzunluk + içerik)
    if pos + 1 > hs_end:
        return None
    sid_len = buf[pos]
    pos += 1 + sid_len
    if pos > hs_end:
        return None

    # cipher_suites (2 bayt uzunluk + içerik)
    if pos + 2 > hs_end:
        return None
    cs_len = int.from_bytes(buf[pos : pos + 2], "big")
    pos += 2 + cs_len
    if pos > hs_end:
        return None

    # compression_methods (1 bayt uzunluk + içerik)
    if pos + 1 > hs_end:
        return None
    comp_len = buf[pos]
    pos += 1 + comp_len
    if pos > hs_end:
        return None

    # Uzantılar (extensions) bölümü yoksa SNI da yoktur
    if pos == hs_end:
        return None
    if pos + 2 > hs_end:
        return None
    ext_total_len = int.from_bytes(buf[pos : pos + 2], "big")
    pos += 2
    ext_end = min(pos + ext_total_len, hs_end)

    # Uzantıları dolaş: type(2) + len(2) + data(len)
    while pos + 4 <= ext_end:
        ext_type = int.from_bytes(buf[pos : pos + 2], "big")
        ext_len = int.from_bytes(buf[pos + 2 : pos + 4], "big")
        pos += 4
        next_ext = pos + ext_len
        if next_ext > ext_end:
            return None

        if ext_type == 0x0000:  # server_name uzantısı
            if pos + 2 > next_ext:
                return None
            sni_list_len = int.from_bytes(buf[pos : pos + 2], "big")
            sni_pos = pos + 2
            sni_end = sni_pos + sni_list_len
            if sni_end > next_ext:
                return None

            while sni_pos + 3 <= sni_end:
                name_type = buf[sni_pos]
                name_len = int.from_bytes(buf[sni_pos + 1 : sni_pos + 3], "big")
                sni_pos += 3
                if sni_pos + name_len > sni_end:
                    return None
                if name_type == 0x00:  # host_name
                    raw_host = buf[sni_pos : sni_pos + name_len]
                    try:
                        decoded = raw_host.decode("ascii")
                    except UnicodeDecodeError:
                        return None
                    return sanitize_hostname(decoded, strip_trailing_dot=False)
                sni_pos += name_len
            return None

        pos = next_ext

    return None


def _short_str(value: Any, max_len: int = 160) -> str:
    """Herhangi bir Scapy alan değerini güvenli, kısa bir metne dönüştürür."""
    if value is None:
        return "-"
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    else:
        text = str(value)
    cleaned = "".join(ch if (ch.isprintable() or ch == " ") else "." for ch in text)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1] + "…"
    return cleaned


def _format_hex_field(value: Any, width: int = 4) -> str:
    """Sayısal başlık alanlarını (Ethernet type, checksum) onaltılık olarak biçimlendirir."""
    if value is None:
        return "-"
    try:
        return f"0x{int(value):0{width}x}"
    except Exception:
        return _short_str(value)


def _format_tcp_options(options: Any) -> str:
    """Scapy TCP seçenek listesini kısa okunabilir metne çevirir."""
    if not options:
        return "-"
    parts: list[str] = []
    try:
        for item in options:
            if isinstance(item, tuple) and len(item) >= 1:
                opt_name = str(item[0])
                opt_val = item[1] if len(item) > 1 else None
                if opt_name in ("NOP", "EOL"):
                    continue
                if opt_val is None or opt_val == b"":
                    parts.append(opt_name)
                else:
                    parts.append(f"{opt_name}={_short_str(opt_val, 32)}")
            else:
                parts.append(_short_str(item, 32))
            if len(parts) >= 8:
                break
    except Exception:
        return _short_str(options, 80)
    return ", ".join(parts) if parts else "-"


def _decode_dns_name(raw_name: Any) -> str:
    """DNS qname/rrname alanını sondaki noktasız okunabilir metne çevirir."""
    if raw_name is None:
        return "-"
    if isinstance(raw_name, bytes):
        return _short_str(raw_name.decode("utf-8", errors="replace").rstrip(".")) or "."
    return _short_str(str(raw_name).rstrip(".")) or "."


def _dns_type_label(qtype: Any) -> str:
    """DNS kayıt türünü (ör. 1 -> A, 28 -> AAAA) metinleştirir."""
    try:
        num = int(qtype)
        return _DNS_TYPE_NAMES.get(num, str(num))
    except Exception:
        return _short_str(qtype)


def _iter_dns_chain(head: Any, expected_cls: Any, limit: int = MAX_DNS_RECORDS) -> list[Any]:
    """Scapy'nin liste (2.6+) veya bağlı liste (.payload) biçimindeki DNSQR/DNSRR kayıtlarını güvenle toplar."""
    items: list[Any] = []
    if head is None:
        return items

    if isinstance(head, (list, tuple)):
        for elem in head:
            if len(items) >= limit:
                break
            if elem is None or isinstance(elem, NoPayload):
                continue
            if expected_cls is not None and not isinstance(elem, expected_cls):
                continue
            items.append(elem)
        return items

    current = head
    while current is not None and len(items) < limit:
        if isinstance(current, NoPayload):
            break
        if expected_cls is not None and not isinstance(current, expected_cls):
            break
        items.append(current)
        next_item = getattr(current, "payload", None)
        if next_item is current:
            break
        current = next_item
    return items


def _transport_payload_bytes(pkt: Any, transport_cls: Any) -> bytes:
    """
    TCP veya UDP katmanının üstündeki uygulama yükünü bayt olarak döner;
    Ethernet minimum çerçeve dolgusunu (Padding) hariç tutar.
    """
    if not SCAPY_PARSER_AVAILABLE or transport_cls is None or not pkt.haslayer(transport_cls):
        return b""
    try:
        layer = pkt[transport_cls].payload
        if layer is None or isinstance(layer, NoPayload):
            return b""
        if Padding is not None and isinstance(layer, Padding):
            return b""
        if Raw is not None and isinstance(layer, Raw):
            return bytes(layer.load)
        data = bytes(layer)
        if Padding is not None and layer.haslayer(Padding):
            pad_len = len(bytes(layer[Padding]))
            if 0 < pad_len <= len(data):
                data = data[:-pad_len]
        return data
    except Exception:
        return b""


def dissect_layers(pkt: Any) -> list[dict[str, Any]]:
    """
    Ham Scapy paketini katman katman ayrıştırır.

    Dönen biçim:
        [{"name": "Ethernet", "fields": [["src", "..."], ...]}, ...]

    Bozuk paketlerde hiçbir zaman istisna fırlatmaz.
    """
    layers: list[dict[str, Any]] = []
    if pkt is None or not SCAPY_PARSER_AVAILABLE:
        return layers

    # 1) Ethernet
    try:
        if Ether is not None and pkt.haslayer(Ether):
            eth = pkt[Ether]
            layers.append(
                {
                    "name": "Ethernet",
                    "fields": [
                        ["src", _short_str(getattr(eth, "src", None))],
                        ["dst", _short_str(getattr(eth, "dst", None))],
                        ["type", _format_hex_field(getattr(eth, "type", None), 4)],
                    ],
                }
            )
    except Exception:
        pass

    # 2) ARP
    try:
        if ARP is not None and pkt.haslayer(ARP):
            arp = pkt[ARP]
            op_val = getattr(arp, "op", None)
            try:
                op_int = int(op_val)
                op_name = _ARP_OP_NAMES.get(op_int)
                op_str = f"{op_int} ({op_name})" if op_name else str(op_int)
            except Exception:
                op_str = _short_str(op_val)
            layers.append(
                {
                    "name": "ARP",
                    "fields": [
                        ["op", op_str],
                        ["sender_ip", _short_str(getattr(arp, "psrc", None))],
                        ["sender_mac", _short_str(getattr(arp, "hwsrc", None))],
                        ["target_ip", _short_str(getattr(arp, "pdst", None))],
                        ["target_mac", _short_str(getattr(arp, "hwdst", None))],
                    ],
                }
            )
    except Exception:
        pass

    # 3) IPv4
    try:
        if IP is not None and pkt.haslayer(IP):
            ip = pkt[IP]
            layers.append(
                {
                    "name": "IPv4",
                    "fields": [
                        ["version", _short_str(getattr(ip, "version", None))],
                        ["ihl", _short_str(getattr(ip, "ihl", None))],
                        ["tos", _format_hex_field(getattr(ip, "tos", None), 2)],
                        ["len", _short_str(getattr(ip, "len", None))],
                        ["id", _short_str(getattr(ip, "id", None))],
                        ["flags", _short_str(getattr(ip, "flags", "")) or "-"],
                        ["frag", _short_str(getattr(ip, "frag", None))],
                        ["ttl", _short_str(getattr(ip, "ttl", None))],
                        ["proto", _short_str(getattr(ip, "proto", None))],
                        ["chksum", _format_hex_field(getattr(ip, "chksum", None), 4)],
                        ["src", _short_str(getattr(ip, "src", None))],
                        ["dst", _short_str(getattr(ip, "dst", None))],
                    ],
                }
            )
    except Exception:
        pass

    # 4) IPv6
    try:
        if IPv6 is not None and pkt.haslayer(IPv6):
            ip6 = pkt[IPv6]
            layers.append(
                {
                    "name": "IPv6",
                    "fields": [
                        ["src", _short_str(getattr(ip6, "src", None))],
                        ["dst", _short_str(getattr(ip6, "dst", None))],
                        ["nh", _short_str(getattr(ip6, "nh", None))],
                        ["hlim", _short_str(getattr(ip6, "hlim", None))],
                        ["plen", _short_str(getattr(ip6, "plen", None))],
                    ],
                }
            )
    except Exception:
        pass

    # 5) TCP
    tcp_payload = b""
    try:
        if TCP is not None and pkt.haslayer(TCP):
            tcp = pkt[TCP]
            flags_letters = _short_str(getattr(tcp, "flags", "")) or "-"
            layers.append(
                {
                    "name": "TCP",
                    "fields": [
                        ["sport", _short_str(getattr(tcp, "sport", None))],
                        ["dport", _short_str(getattr(tcp, "dport", None))],
                        ["seq", _short_str(getattr(tcp, "seq", None))],
                        ["ack", _short_str(getattr(tcp, "ack", None))],
                        ["dataofs", _short_str(getattr(tcp, "dataofs", None))],
                        ["flags", flags_letters],
                        ["window", _short_str(getattr(tcp, "window", None))],
                        ["chksum", _format_hex_field(getattr(tcp, "chksum", None), 4)],
                        ["urgptr", _short_str(getattr(tcp, "urgptr", None))],
                        ["options", _format_tcp_options(getattr(tcp, "options", None))],
                    ],
                }
            )
            tcp_payload = _transport_payload_bytes(pkt, TCP)
    except Exception:
        pass

    # 6) UDP
    try:
        if UDP is not None and pkt.haslayer(UDP):
            udp = pkt[UDP]
            layers.append(
                {
                    "name": "UDP",
                    "fields": [
                        ["sport", _short_str(getattr(udp, "sport", None))],
                        ["dport", _short_str(getattr(udp, "dport", None))],
                        ["len", _short_str(getattr(udp, "len", None))],
                        ["chksum", _format_hex_field(getattr(udp, "chksum", None), 4)],
                    ],
                }
            )
    except Exception:
        pass

    # 7) ICMP
    try:
        if ICMP is not None and pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            layers.append(
                {
                    "name": "ICMP",
                    "fields": [
                        ["type", _short_str(getattr(icmp, "type", None))],
                        ["code", _short_str(getattr(icmp, "code", None))],
                        ["id", _short_str(getattr(icmp, "id", None))],
                        ["seq", _short_str(getattr(icmp, "seq", None))],
                    ],
                }
            )
    except Exception:
        pass

    # 8) DNS
    try:
        if DNS is not None and pkt.haslayer(DNS):
            dns = pkt[DNS]
            qr_val = getattr(dns, "qr", None)
            qr_str = "0 (Sorgu)" if qr_val == 0 else ("1 (Yanıt)" if qr_val == 1 else _short_str(qr_val))
            dns_fields: list[list[str]] = [
                ["id", _short_str(getattr(dns, "id", None))],
                ["qr", qr_str],
                ["opcode", _short_str(getattr(dns, "opcode", None))],
                ["rcode", _short_str(getattr(dns, "rcode", None))],
                ["qdcount", _short_str(getattr(dns, "qdcount", None))],
                ["ancount", _short_str(getattr(dns, "ancount", None))],
            ]

            questions = _iter_dns_chain(getattr(dns, "qd", None), DNSQR, limit=MAX_DNS_RECORDS)
            for idx, q in enumerate(questions, start=1):
                qname = _decode_dns_name(getattr(q, "qname", None))
                qtype = _dns_type_label(getattr(q, "qtype", None))
                dns_fields.append([f"question[{idx}]", f"{qname} ({qtype})"])

            answers = _iter_dns_chain(getattr(dns, "an", None), DNSRR, limit=MAX_DNS_RECORDS)
            for idx, ans in enumerate(answers, start=1):
                rrname = _decode_dns_name(getattr(ans, "rrname", None))
                rtype = _dns_type_label(getattr(ans, "type", None))
                rdata = _short_str(getattr(ans, "rdata", None), 100)
                dns_fields.append([f"answer[{idx}]", f"{rrname} {rtype} -> {rdata}"])

            layers.append({"name": "DNS", "fields": dns_fields})
    except Exception:
        pass

    # 9) TLS (SNI ve tam ClientHello varsa JA3 parmak izi)
    try:
        if tcp_payload:
            from backend.ja3 import ja3_hash, ja3_string, parse_client_hello

            sni_host = extract_sni(tcp_payload)
            hello = parse_client_hello(tcp_payload)
            if hello is not None and not sni_host:
                sni_host = hello.get("sni")
            if sni_host or hello is not None:
                tls_fields: list[list[str]] = [["handshake", "ClientHello"]]
                if sni_host:
                    tls_fields.append(["sni", sni_host])
                if hello is not None:
                    j_str = ja3_string(hello)
                    tls_fields.append(["ja3", ja3_hash(j_str)])
                    tls_fields.append(["ja3_string", j_str])
                layers.append(
                    {
                        "name": "TLS",
                        "fields": tls_fields,
                    }
                )
    except Exception:
        pass

    # 10) Raw / Payload
    try:
        if Raw is not None and pkt.haslayer(Raw):
            raw_data = bytes(pkt[Raw].load)
            layers.append(
                {
                    "name": "Payload",
                    "fields": [["length", f"{len(raw_data)} B"]],
                }
            )
    except Exception:
        pass

    return layers


def hex_dump(data: bytes, max_bytes: int = 4096) -> dict[str, Any]:
    """
    Ham baytları 16 baytlık Wireshark tarzı Hex + ASCII satırlarına biçimlendirir:
        `0000  45 00 00 3c 1c 46 40 00  40 06 b1 e6 c0 00 02 0a  |E..<.F@.@.......|`
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return {"lines": [], "length": 0, "truncated": False}

    raw = bytes(data)
    total_len = len(raw)
    cap = max(0, int(max_bytes))
    truncated = total_len > cap
    view = raw[:cap]

    lines: list[str] = []
    for offset in range(0, len(view), 16):
        chunk = view[offset : offset + 16]
        left_hex = " ".join(f"{b:02x}" for b in chunk[:8])
        right_hex = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{left_hex:<23}  {right_hex:<23}"
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part}  |{ascii_part}|")

    return {
        "lines": lines,
        "length": total_len,
        "truncated": truncated,
    }


def _extract_flow_tuple(pkt: Any) -> tuple[str, str, int, str, int] | None:
    """Scapy paketinden (TCP|UDP, src_ip, src_port, dst_ip, dst_port) beşlisini çıkarır."""
    if pkt is None or not SCAPY_PARSER_AVAILABLE:
        return None
    try:
        if IP is not None and pkt.haslayer(IP):
            src_ip = str(pkt[IP].src)
            dst_ip = str(pkt[IP].dst)
        elif IPv6 is not None and pkt.haslayer(IPv6):
            src_ip = str(pkt[IPv6].src)
            dst_ip = str(pkt[IPv6].dst)
        else:
            return None

        if TCP is not None and pkt.haslayer(TCP):
            return ("TCP", src_ip, int(pkt[TCP].sport), dst_ip, int(pkt[TCP].dport))
        if UDP is not None and pkt.haslayer(UDP):
            return ("UDP", src_ip, int(pkt[UDP].sport), dst_ip, int(pkt[UDP].dport))
        return None
    except Exception:
        return None


def _format_endpoint(ip: str, port: int) -> str:
    """IPv4 için `ip:port`, IPv6 için `[ip]:port` biçimi döner."""
    if ":" in ip:
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def _decode_stream_text(data: bytes) -> str:
    """
    Akış baytlarını UTF-8 (hatalı baytlar yerine yedek karakter) olarak çözer;
    \\n, \\r ve \\t dışındaki tüm kontrol karakterlerini '.' ile değiştirir.
    """
    decoded = data.decode("utf-8", errors="replace")
    out: list[str] = []
    for ch in decoded:
        code = ord(ch)
        if ch in ("\n", "\r", "\t") or (code >= 32 and code != 127 and not (0x80 <= code <= 0x9F)):
            out.append(ch)
        else:
            out.append(".")
    return "".join(out)


def reconstruct_stream(
    target: Any,
    packets: list[Any],
    max_bytes: int = DEFAULT_STREAM_MAX_BYTES,
) -> dict[str, Any]:
    """
    Seçilen bir TCP veya UDP paketinin ait olduğu konuşmayı tampondaki ham paketlerden
    yeniden kurar (Follow Stream).

    Raises:
        ValueError: Hedef paket IPv4/IPv6 üzerinde TCP veya UDP değilse.
    """
    # shortcut: only packets still in the 500-packet ring buffer are used; older parts of a long stream are missing.
    target_flow = _extract_flow_tuple(target)
    if target_flow is None:
        raise ValueError("Konuşma takibi yalnızca TCP veya UDP paketleri için desteklenir.")

    proto, t_src_ip, t_src_port, t_dst_ip, t_dst_port = target_flow
    t_ep_a = (t_src_ip, t_src_port)
    t_ep_b = (t_dst_ip, t_dst_port)
    conv_key = (proto, tuple(sorted((t_ep_a, t_ep_b))))
    transport_cls = TCP if proto == "TCP" else UDP

    matching: list[tuple[Any, tuple[str, int], tuple[str, int]]] = []
    for pkt in packets:
        flow = _extract_flow_tuple(pkt)
        if flow is None:
            continue
        p_proto, s_ip, s_port, d_ip, d_port = flow
        ep_src = (s_ip, s_port)
        ep_dst = (d_ip, d_port)
        if (p_proto, tuple(sorted((ep_src, ep_dst)))) == conv_key:
            matching.append((pkt, ep_src, ep_dst))

    # İstemci yönünü belirle: önce TCP SYN (ACK'sız) ara, yoksa ilk eşleşen paketin kaynağı
    client_ep: tuple[str, int] | None = None
    server_ep: tuple[str, int] | None = None
    if proto == "TCP":
        for pkt, ep_src, ep_dst in matching:
            try:
                flags_str = str(pkt[TCP].flags)
                if "S" in flags_str and "A" not in flags_str:
                    client_ep = ep_src
                    server_ep = ep_dst
                    break
            except Exception:
                continue

    if client_ep is None or server_ep is None:
        if matching:
            _, client_ep, server_ep = matching[0]
        else:
            client_ep, server_ep = t_ep_a, t_ep_b

    cap = max(0, int(max_bytes))
    seen_tcp: set[tuple[str, int, int]] = set()
    raw_segments: list[tuple[str, bytearray]] = []
    total_bytes = 0
    truncated = False

    for pkt, ep_src, _ep_dst in matching:
        direction = "client" if ep_src == client_ep else "server"
        payload = _transport_payload_bytes(pkt, transport_cls)
        if not payload:
            continue

        if proto == "TCP":
            try:
                seq_num = int(pkt[TCP].seq)
            except Exception:
                seq_num = -1
            retx_key = (direction, seq_num, len(payload))
            if retx_key in seen_tcp:
                continue
            seen_tcp.add(retx_key)

        if total_bytes >= cap:
            truncated = True
            continue

        remaining = cap - total_bytes
        if len(payload) > remaining:
            payload = payload[:remaining]
            truncated = True

        total_bytes += len(payload)
        if raw_segments and raw_segments[-1][0] == direction:
            raw_segments[-1][1].extend(payload)
        else:
            raw_segments.append((direction, bytearray(payload)))

    segments = [
        {
            "dir": seg_dir,
            "text": _decode_stream_text(bytes(buf)),
            "bytes": len(buf),
        }
        for seg_dir, buf in raw_segments
    ]

    return {
        "protocol": proto,
        "client": _format_endpoint(client_ep[0], client_ep[1]),
        "server": _format_endpoint(server_ep[0], server_ep[1]),
        "packet_count": len(matching),
        "segments": segments,
        "total_bytes": total_bytes,
        "truncated": truncated,
    }
