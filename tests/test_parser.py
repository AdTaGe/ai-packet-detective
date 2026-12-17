"""
Paket ayrıştırıcı (`backend/parser.py`), TLS SNI çıkarma, alan adı haritası,
katman inceleme (`dissect_layers`) ve Hex dökümü (`hex_dump`) birim testleri.

Tamamen çevrimdışıdır; yalnızca RFC 5737 IP'leri, example.com alan adları ve
yerel yönetimli MAC adresleri kullanılır.
"""

from __future__ import annotations

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw  # type: ignore[import-untyped]

from backend.filters import matches, parse_query
from backend.parser import dissect_layers, extract_sni, hex_dump
from backend.sniffer import PacketSniffer
from tests.conftest import DST_MAC, SRC_MAC


def build_tls_client_hello(hostname: str | bytes | None = "example.com") -> bytes:
    """Sentetik ama RFC 5246/6066 uyumlu TLS 1.2 ClientHello kaydı üretir."""
    extensions = bytearray()
    if hostname is not None:
        host_bytes = hostname.encode("utf-8") if isinstance(hostname, str) else hostname
        # server_name entry: name_type(0x00) + len(2) + host_bytes
        sni_entry = b"\x00" + len(host_bytes).to_bytes(2, "big") + host_bytes
        sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
        # extension 0x0000 (server_name)
        extensions.extend(b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list)

    # Ek bir zararsız uzantı (supported_versions = 0x002b) — yürümeyi doğrulamak için
    sv_data = b"\x02\x03\x04"
    extensions.extend(b"\x00\x2b" + len(sv_data).to_bytes(2, "big") + sv_data)

    body = bytearray()
    body.extend(b"\x03\x03")  # ClientHello version: TLS 1.2
    body.extend(bytes(range(32)))  # random (32 bayt)
    body.append(0)  # session_id_len = 0
    body.extend((4).to_bytes(2, "big"))  # cipher_suites_len = 4 (2 suite)
    body.extend(b"\x13\x01\xc0\x2f")
    body.extend(b"\x01\x00")  # compression_methods: len=1, null(0x00)
    body.extend(len(extensions).to_bytes(2, "big"))
    body.extend(extensions)

    # Handshake header: type=0x01 (ClientHello) + length(3)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    # TLS record header: type=0x16 (Handshake), version=0x0301, length(2)
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def test_extract_sni_valid_and_lowercase():
    hello = build_tls_client_hello("ExAmPlE.CoM")
    assert extract_sni(hello) == "example.com"

    sub_hello = build_tls_client_hello("api_v2.sub-host.example.org")
    assert extract_sni(sub_hello) == "api_v2.sub-host.example.org"


def test_extract_sni_truncated_every_prefix_never_raises():
    hello = build_tls_client_hello("example.com")
    assert extract_sni(hello) == "example.com"

    # Her önek kesmesinde istisna fırlatmamalı; SNI tamamen eldeyse bulunmalı, değilse None
    sni_end = hello.index(b"example.com") + len(b"example.com")
    for cut in range(len(hello)):
        expected = "example.com" if cut >= sni_end else None
        assert extract_sni(hello[:cut]) == expected


def test_extract_sni_from_first_segment_of_split_client_hello():
    # ~1.8 KB ClientHello (ör. post-quantum key share) iki TCP segmentine bölünür;
    # SNI ilk segmentte olduğu için yine okunabilmeli.
    hello = build_tls_client_hello("example.com")
    big_ext = b"\x11\xec" + (1500).to_bytes(2, "big") + b"\xaa" * 1500
    # Sona büyük bir uzantı ekleyip tüm uzunluk alanlarını güncelle
    body = hello[9:] + big_ext
    ext_len_pos = 2 + 32 + 1 + 2 + 4 + 2  # version+random+sid+cipher_suites+compression → extensions_len
    ext_len = int.from_bytes(body[ext_len_pos : ext_len_pos + 2], "big") + len(big_ext)
    body = body[:ext_len_pos] + ext_len.to_bytes(2, "big") + body[ext_len_pos + 2 :]
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    full = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
    assert len(full) > 1460
    assert extract_sni(full) == "example.com"
    assert extract_sni(full[:1460]) == "example.com"


def test_extract_sni_non_handshake_and_invalid_hostnames():
    # Düz HTTP ve rastgele veri
    assert extract_sni(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n") is None
    assert extract_sni(b"") is None
    assert extract_sni(b"\x17\x03\x03\x00\x05hello") is None  # Application Data (0x17)
    assert extract_sni(build_tls_client_hello(None)) is None  # SNI uzantısı yok

    # Geçersiz karakterler veya uzunluk aşımı içeren SNI alan adları reddedilmeli
    bad_hosts: list[str | bytes] = [
        "bad host.example.com",
        "<script>alert(1)</script>",
        "example.com/path",
        "ex\x00ample.com",
        b"exa\xffmple.com",
        "",
        ".example.com",
        "example.com.",
        "a..example.com",
        ("a" * 50 + ".") * 6,  # > 253 karakter
    ]
    for bad in bad_hosts:
        assert extract_sni(build_tls_client_hello(bad)) is None, f"Reddedilmeliydi: {bad!r}"


def test_sniffer_parse_packet_sni_and_hostname_map():
    sniffer = PacketSniffer(max_packets=50, max_alerts=20)
    hello = build_tls_client_hello("example.com")

    pkt_443 = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="203.0.113.5")
        / TCP(sport=51000, dport=443, flags="PA")
        / Raw(hello)
    )
    parsed = sniffer._parse_packet(pkt_443)
    assert parsed is not None
    assert parsed["protocol"] == "HTTPS"
    assert parsed["sni"] == "example.com"
    assert parsed["remote_hostname"] == "example.com"
    assert "sni: example.com" in parsed["info"]

    # Aynı sunucudan dönen sonraki paket (SNI içermese bile) remote_hostname taşımalı
    reply_pkt = (
        Ether(src=DST_MAC, dst=SRC_MAC)
        / IP(src="203.0.113.5", dst="192.0.2.10")
        / TCP(sport=443, dport=51000, flags="A")
    )
    parsed_reply = sniffer._parse_packet(reply_pkt)
    assert parsed_reply is not None
    assert parsed_reply["sni"] is None
    assert parsed_reply["remote_hostname"] == "example.com"

    # 443 dışındaki TCP portunda da SNI yakalanmalı ama mevcut protokol (TCP) korunmalı
    pkt_8443 = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="198.51.100.84")
        / TCP(sport=51001, dport=8443, flags="PA")
        / Raw(build_tls_client_hello("alt.example.org"))
    )
    parsed_8443 = sniffer._parse_packet(pkt_8443)
    assert parsed_8443 is not None
    assert parsed_8443["protocol"] == "TCP"
    assert parsed_8443["sni"] == "alt.example.org"
    assert "sni: alt.example.org" in parsed_8443["info"]

    # Sorgu çubuğu serbest metin araması sni ve remote_hostname ile eşleşmeli
    assert matches(parsed_reply, parse_query("example.com")) is True
    assert matches(parsed_8443, parse_query("alt.example.org")) is True

    # clear() alan adı haritasını temizlemeli
    sniffer.clear()
    after_clear = sniffer._parse_packet(reply_pkt)
    assert after_clear is not None
    assert after_clear["remote_hostname"] is None


def test_hex_dump_format_and_truncation():
    sample = bytes(range(20)) + b"HelloWorld!"
    dumped = hex_dump(sample, max_bytes=4096)
    assert dumped["length"] == len(sample)
    assert dumped["truncated"] is False
    assert len(dumped["lines"]) == 2

    # İlk satır: 0000  8 bayt  8 bayt  |16 ascii|
    line0 = dumped["lines"][0]
    assert line0.startswith("0000  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  |")
    assert line0.endswith("|................|")

    # İkinci satır: yazdırılabilir karakterler görünür, yazdırılamazlar '.'
    line1 = dumped["lines"][1]
    assert line1.startswith("0010  ")
    assert "|....HelloWorld!|" in line1

    # Kesme (truncation) testi
    truncated = hex_dump(b"A" * 100, max_bytes=32)
    assert truncated["length"] == 100
    assert truncated["truncated"] is True
    assert len(truncated["lines"]) == 2


def test_dissect_layers_tcp_and_dns():
    hello = build_tls_client_hello("example.com")
    tcp_pkt = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="203.0.113.5")
        / TCP(sport=50000, dport=443, flags="PA", options=[("MSS", 1460)])
        / Raw(hello)
    )
    tcp_layers = dissect_layers(tcp_pkt)
    tcp_names = [layer["name"] for layer in tcp_layers]
    assert tcp_names == ["Ethernet", "IPv4", "TCP", "TLS", "Payload"]

    tcp_fields = dict(tcp_layers[2]["fields"])
    assert tcp_fields["flags"] == "PA"
    assert "MSS=1460" in tcp_fields["options"]

    tls_fields = dict(tcp_layers[3]["fields"])
    assert tls_fields["handshake"] == "ClientHello"
    assert tls_fields["sni"] == "example.com"

    dns_pkt = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="203.0.113.53", dst="192.0.2.10")
        / UDP(sport=53, dport=53010)
        / DNS(
            id=42,
            qr=1,
            qd=DNSQR(qname="www.example.com"),
            an=DNSRR(rrname="www.example.com", type="A", rdata="198.51.100.20"),
        )
    )
    dns_layers = dissect_layers(dns_pkt)
    dns_names = [layer["name"] for layer in dns_layers]
    assert dns_names == ["Ethernet", "IPv4", "UDP", "DNS"]

    dns_fields = dict(dns_layers[3]["fields"])
    assert "www.example.com" in dns_fields["question[1]"]
    assert "198.51.100.20" in dns_fields["answer[1]"]
