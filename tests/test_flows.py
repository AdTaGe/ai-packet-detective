"""
Zeek `conn.log` tarzı akış tablosu (`backend/flows.py`) ve `/api/flows` testleri.

Tamamen çevrimdışıdır; yalnızca RFC 5737 dokümantasyon IP'leri kullanılır.
"""

from __future__ import annotations

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Ether  # type: ignore[import-untyped]

from backend import main as main_mod
from backend.flows import FlowTable
from tests.conftest import DST_MAC, SRC_MAC


def test_flow_table_tcp_states_udp_icmp_counters_and_sorting(make_packet):
    ft = FlowTable()
    base = 1_700_000_000.0

    # 1) TCP SF (tam 3-yollu el sıkışma + veri + çift yönlü FIN)
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.10", src_port=50000, dst_ip="198.51.100.10", dst_port=443, tcp_flags="SYN", length=60), base)
    ft.update(make_packet(protocol="TCP", src_ip="198.51.100.10", src_port=443, dst_ip="192.0.2.10", dst_port=50000, tcp_flags="SYN-ACK", length=60), base + 0.1)
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.10", src_port=50000, dst_ip="198.51.100.10", dst_port=443, tcp_flags="ACK", length=52), base + 0.2)
    ft.update(make_packet(protocol="HTTPS", src_ip="192.0.2.10", src_port=50000, dst_ip="198.51.100.10", dst_port=443, tcp_flags="PSH-ACK", length=500, sni="example.com"), base + 0.5)
    ft.update(make_packet(protocol="HTTPS", src_ip="198.51.100.10", src_port=443, dst_ip="192.0.2.10", dst_port=50000, tcp_flags="PSH-ACK", length=1500), base + 1.0)
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.10", src_port=50000, dst_ip="198.51.100.10", dst_port=443, tcp_flags="FIN-ACK", length=52), base + 2.0)
    ft.update(make_packet(protocol="TCP", src_ip="198.51.100.10", src_port=443, dst_ip="192.0.2.10", dst_port=50000, tcp_flags="FIN-ACK", length=52), base + 2.5)

    # 2) TCP S0 (SYN, yanıt yok)
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.11", src_port=50001, dst_ip="198.51.100.11", dst_port=22, tcp_flags="SYN", length=60), base + 3.0)

    # 3) TCP REJ (SYN -> RST yanıtı)
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.12", src_port=50002, dst_ip="198.51.100.12", dst_port=80, tcp_flags="SYN", length=60), base + 4.0)
    ft.update(make_packet(protocol="TCP", src_ip="198.51.100.12", src_port=80, dst_ip="192.0.2.12", dst_port=50002, tcp_flags="RST-ACK", length=54), base + 4.05)

    # 4) TCP RSTO (kuruldu, başlatıcı sıfırladı)
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.13", src_port=50003, dst_ip="198.51.100.13", dst_port=8080, tcp_flags="SYN", length=60), base + 5.0)
    ft.update(make_packet(protocol="TCP", src_ip="198.51.100.13", src_port=8080, dst_ip="192.0.2.13", dst_port=50003, tcp_flags="SYN-ACK", length=60), base + 5.1)
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.13", src_port=50003, dst_ip="198.51.100.13", dst_port=8080, tcp_flags="RST", length=54), base + 5.2, alert_count=1)

    # 5) UDP DNS akışı
    ft.update(make_packet(protocol="DNS", src_ip="192.0.2.14", src_port=53000, dst_ip="203.0.113.53", dst_port=53, tcp_flags="", length=74), base + 6.0)
    ft.update(make_packet(protocol="DNS", src_ip="203.0.113.53", src_port=53, dst_ip="192.0.2.14", dst_port=53000, tcp_flags="", length=120), base + 6.02)

    # 6) ICMP akışı
    ft.update(make_packet(protocol="ICMP", src_ip="192.0.2.15", src_port=None, dst_ip="203.0.113.1", dst_port=None, tcp_flags="", icmp_type=8, length=98), base + 7.0)
    ft.update(make_packet(protocol="ICMP", src_ip="203.0.113.1", src_port=None, dst_ip="192.0.2.15", dst_port=None, tcp_flags="", icmp_type=0, length=98), base + 7.01)

    res = ft.query(sort="bytes", limit=50)
    assert res["total"] == 6
    by_orig = {f["orig_h"]: f for f in res["flows"]}

    # SF akışı: yön sayıları, süre, servis, hostname, originator doğrulaması
    sf = by_orig["192.0.2.10"]
    assert sf["conn_state"] == "SF"
    assert sf["proto"] == "tcp"
    assert sf["service"] == "tls"
    assert sf["hostname"] == "example.com"
    assert sf["orig_p"] == 50000 and sf["resp_p"] == 443
    assert sf["orig_pkts"] == 4 and sf["resp_pkts"] == 3
    assert sf["orig_bytes"] == 60 + 52 + 500 + 52
    assert sf["resp_bytes"] == 60 + 1500 + 52
    assert sf["duration"] == 2.5

    assert by_orig["192.0.2.11"]["conn_state"] == "S0"
    assert by_orig["192.0.2.11"]["service"] == "ssh"
    assert by_orig["192.0.2.12"]["conn_state"] == "REJ"
    assert by_orig["192.0.2.13"]["conn_state"] == "RSTO"
    assert by_orig["192.0.2.13"]["alerts"] == 1

    dns_flow = by_orig["192.0.2.14"]
    assert dns_flow["proto"] == "udp"
    assert dns_flow["service"] == "dns"
    assert dns_flow["conn_state"] == "-"
    assert dns_flow["orig_pkts"] == 1 and dns_flow["resp_pkts"] == 1
    assert dns_flow["orig_bytes"] == 74 and dns_flow["resp_bytes"] == 120

    icmp_flow = by_orig["192.0.2.15"]
    assert icmp_flow["proto"] == "icmp"
    assert icmp_flow["conn_state"] == "-"
    assert icmp_flow["orig_p"] is None and icmp_flow["resp_p"] is None
    assert icmp_flow["orig_pkts"] == 1 and icmp_flow["resp_pkts"] == 1

    # Sıralama kontrolleri
    assert res["flows"][0]["orig_h"] == "192.0.2.10"  # en yüksek bayt
    by_pkts = ft.query(sort="packets")["flows"]
    assert by_pkts[0]["orig_h"] == "192.0.2.10"  # 7 paket
    by_dur = ft.query(sort="duration")["flows"]
    assert by_dur[0]["orig_h"] == "192.0.2.10"  # 2.5 sn
    by_start = ft.query(sort="start")["flows"]
    assert by_start[0]["orig_h"] == "192.0.2.15"  # en yeni başlangıç


def test_flow_table_eviction_cap_evicts_oldest_last_ts(make_packet):
    ft = FlowTable(max_flows=3)
    base = 1_700_000_000.0

    # 3 akış ekle; ilk akışı sonradan güncelle ki en eski last_ts 2. akışta olsun
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.1", src_port=1001, dst_ip="198.51.100.1", dst_port=80, tcp_flags="SYN"), base + 1.0)
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.2", src_port=1002, dst_ip="198.51.100.2", dst_port=80, tcp_flags="SYN"), base + 2.0)
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.3", src_port=1003, dst_ip="198.51.100.3", dst_port=80, tcp_flags="SYN"), base + 3.0)
    # 1. akışı canlandır
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.1", src_port=1001, dst_ip="198.51.100.1", dst_port=80, tcp_flags="ACK"), base + 4.0)
    # 4. akış eklendiğinde en eski last_ts'ye sahip 192.0.2.2 atılmalı
    ft.update(make_packet(protocol="TCP", src_ip="192.0.2.4", src_port=1004, dst_ip="198.51.100.4", dst_port=80, tcp_flags="SYN"), base + 5.0)

    res = ft.query(limit=10)
    assert res["total"] == 3
    origs = {f["orig_h"] for f in res["flows"]}
    assert origs == {"192.0.2.1", "192.0.2.3", "192.0.2.4"}


def test_flows_api_endpoint_shape_and_q_filter(client):
    base = 1_700_000_100.0
    p1 = Ether(src=SRC_MAC, dst=DST_MAC) / IP(src="192.0.2.30", dst="198.51.100.30") / TCP(sport=51111, dport=443, flags="S")
    p2 = Ether(src=SRC_MAC, dst=DST_MAC) / IP(src="192.0.2.31", dst="203.0.113.53") / UDP(sport=51112, dport=53) / DNS(rd=1, qr=0, qd=DNSQR(qname="www.example.com"))
    p3 = Ether(src=SRC_MAC, dst=DST_MAC) / IP(src="192.0.2.32", dst="203.0.113.99") / ICMP(type=8, code=0)

    main_mod.sniffer._record_packet(p1, capture_time=base)
    main_mod.sniffer._record_packet(p2, capture_time=base + 1.0)
    main_mod.sniffer._record_packet(p3, capture_time=base + 2.0)

    resp = client.get("/api/flows?sort=start&limit=200")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["total"] == 3
    assert len(data["flows"]) == 3
    expected_keys = {
        "uid", "ts", "last_ts", "duration", "proto", "service",
        "orig_h", "orig_p", "resp_h", "resp_p",
        "orig_pkts", "resp_pkts", "orig_bytes", "resp_bytes",
        "conn_state", "hostname", "alerts",
    }
    assert expected_keys.issubset(data["flows"][0].keys())

    # q filtresi (case-insensitive alt metin)
    q_dns = client.get("/api/flows?q=DNS")
    assert q_dns.status_code == 200
    assert q_dns.json()["total"] == 1
    assert q_dns.json()["flows"][0]["service"] == "dns"

    q_ip = client.get("/api/flows?q=203.0.113.99")
    assert q_ip.status_code == 200
    assert q_ip.json()["total"] == 1
    assert q_ip.json()["flows"][0]["proto"] == "icmp"

    # Yabancı Origin engellenmeli
    assert client.get("/api/flows", headers={"Origin": "https://evil.example"}).status_code == 403
