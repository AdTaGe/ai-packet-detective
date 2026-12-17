"""
Paket filtreleme sorgu ayrıştırıcısı (`backend/filters.py`) ve `GET /api/packets` testleri.
"""

from __future__ import annotations

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw  # type: ignore[import-untyped]

from backend import main as main_mod
from backend.filters import matches, parse_query
from tests.conftest import DST_MAC, SRC_MAC


def test_parse_and_match_protocol_tokens(make_packet):
    tcp_pkt = make_packet(protocol="TCP", info="TCP SYN -> 8443")
    udp_pkt = make_packet(protocol="UDP", info="UDP 51000 -> 123 (64 B)", tcp_flags="")
    dns_pkt = make_packet(protocol="DNS", dns_query="www.example.com", dst_port=53, tcp_flags="")
    http_pkt = make_packet(protocol="HTTP", dst_port=80, info="HTTP GET / HTTP/1.1")
    https_pkt = make_packet(protocol="HTTPS", dst_port=443, info="HTTPS (TLS) [SYN] -> 443")
    quic_pkt = make_packet(protocol="HTTPS", dst_port=443, info="QUIC / HTTPS (UDP 443) 52000 -> 443", tcp_flags="")
    icmp_pkt = make_packet(protocol="ICMP", src_port=None, dst_port=None, tcp_flags="", info="ICMP Echo Request")
    arp_pkt = make_packet(protocol="ARP", src_port=None, dst_port=None, tcp_flags="", info="ARP Sorgusu")

    for token, expected in [
        ("proto:tcp", tcp_pkt),
        ("PROTO:UDP", udp_pkt),
        ("proto:dns", dns_pkt),
        ("proto:http", http_pkt),
        ("proto:https", https_pkt),
        ("proto:icmp", icmp_pkt),
        ("proto:arp", arp_pkt),
        ("proto:quic", quic_pkt),
    ]:
        flt = parse_query(token)
        assert flt.is_valid, (token, flt.errors)
        assert matches(expected, flt) is True

    # QUIC filtresi normal TCP HTTPS paketini eşleştirmemeli
    assert matches(https_pkt, parse_query("proto:quic")) is False
    # TCP filtresi UDP paketini eşleştirmemeli
    assert matches(udp_pkt, parse_query("proto:tcp")) is False


def test_ip_exact_and_cidr_matching(make_packet):
    pkt = make_packet(src_ip="192.0.2.15", dst_ip="198.51.100.42")

    # Tekil IP (kaynak veya hedef)
    assert matches(pkt, parse_query("ip:192.0.2.15")) is True
    assert matches(pkt, parse_query("ip:198.51.100.42")) is True
    assert matches(pkt, parse_query("ip:203.0.113.1")) is False

    # CIDR eşleşmesi
    assert matches(pkt, parse_query("ip:192.0.2.0/24")) is True
    assert matches(pkt, parse_query("ip:198.51.100.0/24")) is True
    assert matches(pkt, parse_query("ip:203.0.113.0/24")) is False

    # IPv6 tekil + CIDR
    pkt_v6 = make_packet(src_ip="2001:db8::1", dst_ip="2001:db8:1::9")
    assert matches(pkt_v6, parse_query("ip:2001:db8::1")) is True
    assert matches(pkt_v6, parse_query("ip:2001:db8::/32")) is True
    assert matches(pkt_v6, parse_query("ip:192.0.2.0/24")) is False


def test_port_and_alert_tokens(make_packet):
    pkt_alert = make_packet(src_port=54321, dst_port=443, has_alert=True, alert_ids=[1])
    pkt_clean = make_packet(src_port=54322, dst_port=80, has_alert=False, alert_ids=[])

    assert matches(pkt_alert, parse_query("port:443")) is True
    assert matches(pkt_alert, parse_query("port:54321")) is True
    assert matches(pkt_alert, parse_query("port:80")) is False

    assert matches(pkt_alert, parse_query("alert:true")) is True
    assert matches(pkt_alert, parse_query("alert:false")) is False
    assert matches(pkt_clean, parse_query("alert:false")) is True
    assert matches(pkt_clean, parse_query("alert:true")) is False


def test_combined_and_free_text_queries(make_packet):
    pkt = make_packet(
        protocol="DNS",
        src_ip="192.0.2.25",
        dst_ip="203.0.113.53",
        src_port=53100,
        dst_port=53,
        tcp_flags="",
        info="DNS Sorgusu: portal.example.com",
        dns_query="portal.example.com",
        has_alert=True,
        alert_ids=[7],
    )

    flt = parse_query("proto:dns ip:192.0.2.0/24 port:53 alert:true EXAMPLE.COM")
    assert flt.is_valid
    assert matches(pkt, flt) is True

    # AND koşullarından biri tutmazsa eşleşmez
    assert matches(pkt, parse_query("proto:dns ip:192.0.2.0/24 port:443")) is False
    assert matches(pkt, parse_query("proto:dns nonexistent-keyword")) is False


def test_invalid_tokens_return_errors_without_raising():
    bad_queries = [
        "port:abc",
        "port:70000",
        "port:",
        "ip:999.1.1.1",
        "ip:192.0.2.0/99",
        "ip:",
        "proto:invalidproto",
        "proto:",
        "alert:maybe",
        "alert:",
    ]
    for query in bad_queries:
        flt = parse_query(query)
        assert not flt.is_valid, f"Hata üretmeliydi: {query}"
        assert len(flt.errors) >= 1


def test_api_packets_endpoint_and_alert_flag_integration(client):
    # Sniffer'a sentetik normal + uyarı tetikleyen paketleri doğrudan kaydet
    raw_normal = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="203.0.113.53")
        / UDP(sport=53010, dport=53)
        / DNS(rd=1, qr=0, qd=DNSQR(qname="www.example.com"))
    )
    raw_alert = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.99", dst="198.51.100.80")
        / TCP(sport=50123, dport=80, flags="PA")
        / Raw(b"POST /login HTTP/1.1\r\nHost: example.com\r\n\r\npassword=demo")
    )

    main_mod.sniffer._record_packet(raw_normal)
    main_mod.sniffer._record_packet(raw_alert)

    # alert:true yalnızca şifresiz parola paketini dönmeli
    res_alert = client.get("/api/packets", params={"q": "alert:true"})
    assert res_alert.status_code == 200
    body = res_alert.json()
    assert body["ok"] is True
    assert body["errors"] == []
    assert body["total"] == 2
    assert body["matched"] == 1
    assert body["packets"][0]["has_alert"] is True
    assert len(body["packets"][0]["alert_ids"]) == 1
    assert body["packets"][0]["src_ip"] == "192.0.2.99"

    # CIDR + proto kombinasyonu
    res_dns = client.get("/api/packets", params={"q": "proto:dns ip:192.0.2.0/24 example.com"})
    assert res_dns.status_code == 200
    assert res_dns.json()["matched"] == 1

    # limit parametresi
    res_lim = client.get("/api/packets", params={"limit": 1})
    assert res_lim.status_code == 200
    assert len(res_lim.json()["packets"]) == 1

    # Geçersiz sorgu -> 400 + errors listesi
    res_bad = client.get("/api/packets", params={"q": "port:abc ip:999.1.1.1"})
    assert res_bad.status_code == 400
    bad_body = res_bad.json()
    assert bad_body["ok"] is False
    assert len(bad_body["errors"]) == 2

    # LocalOnlyMiddleware kontrolü
    res_evil = client.get("/api/packets", headers={"Origin": "https://evil.example"})
    assert res_evil.status_code == 403
