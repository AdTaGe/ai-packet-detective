"""
Kural Tabanlı IDS (AnomalyDetector) birim testleri — tamamen çevrimdışı ve sentetik.
"""

from __future__ import annotations

from backend.anomaly_detector import AnomalyDetector


def test_syn_scan_fires_above_15_ports_and_not_at_10(make_packet):
    base = 1_700_000_000.0

    # 10 farklı hedef port (5 sn içinde) -> tetiklenmemeli
    det_low = AnomalyDetector(cooldown_seconds=15.0)
    alerts_10 = []
    for i in range(10):
        pkt = make_packet(
            protocol="TCP",
            src_ip="192.0.2.40",
            dst_ip="198.51.100.10",
            src_port=41000 + i,
            dst_port=1000 + i,
            tcp_flags="SYN",
        )
        alerts_10.extend(det_low.analyze(pkt, timestamp=base + i * 0.2))
    assert alerts_10 == []

    # 16 farklı hedef port (>15, 5 sn içinde) -> syn_scan (critical) tetiklenmeli
    det_high = AnomalyDetector(cooldown_seconds=15.0)
    alerts_16 = []
    for i in range(16):
        pkt = make_packet(
            protocol="TCP",
            src_ip="192.0.2.41",
            dst_ip="198.51.100.10",
            src_port=42000 + i,
            dst_port=2000 + i,
            tcp_flags="SYN",
        )
        alerts_16.extend(det_high.analyze(pkt, timestamp=base + i * 0.2))
    assert len(alerts_16) == 1
    assert alerts_16[0]["rule_id"] == "syn_scan"
    assert alerts_16[0]["severity"] == "critical"


def test_syn_scan_ignores_ports_outside_5s_window(make_packet):
    det = AnomalyDetector(cooldown_seconds=15.0)
    base = 1_700_000_100.0
    fired = []
    # Her 1 saniyede 1 farklı port -> 5 sn kayan pencerede en fazla 6 port bulunur
    for i in range(20):
        pkt = make_packet(
            protocol="TCP",
            src_ip="192.0.2.42",
            dst_ip="198.51.100.10",
            dst_port=3000 + i,
            tcp_flags="SYN",
        )
        fired.extend(det.analyze(pkt, timestamp=base + float(i)))
    assert fired == []


def test_arp_spoofing_triggers_on_mac_change(make_packet):
    det = AnomalyDetector(cooldown_seconds=15.0)
    base = 1_700_000_200.0

    # İlk ARP Reply (meşru MAC) -> uyarı yok
    first = make_packet(
        protocol="ARP",
        arp_op=2,
        src_ip="192.0.2.1",
        dst_ip="192.0.2.10",
        src_mac="02:00:00:00:00:01",
        dst_mac="02:00:00:00:00:02",
        src_port=None,
        dst_port=None,
        tcp_flags="",
    )
    assert det.analyze(first, timestamp=base) == []

    # Aynı IP için farklı MAC ile ikinci ARP Reply -> arp_spoofing (critical)
    spoof = make_packet(
        protocol="ARP",
        arp_op=2,
        src_ip="192.0.2.1",
        dst_ip="192.0.2.10",
        src_mac="02:00:00:00:00:99",
        dst_mac="02:00:00:00:00:02",
        src_port=None,
        dst_port=None,
        tcp_flags="",
    )
    alerts = det.analyze(spoof, timestamp=base + 2.0)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "arp_spoofing"
    assert alerts[0]["severity"] == "critical"


def test_cleartext_http_credentials_detection(make_packet):
    det = AnomalyDetector(cooldown_seconds=15.0)
    base = 1_700_000_300.0

    # Normal şifresiz HTTP (hassas anahtar kelime yok) -> uyarı yok
    clean_http = make_packet(
        protocol="HTTP",
        src_ip="192.0.2.10",
        dst_ip="198.51.100.80",
        dst_port=80,
        info="HTTP GET /index.html HTTP/1.1",
        payload_preview="GET /index.html HTTP/1.1\r\nHost: example.com",
    )
    assert det.analyze(clean_http, timestamp=base) == []

    # Şifresiz HTTP içinde parola/token -> cleartext_http (high)
    cred_http = make_packet(
        protocol="HTTP",
        src_ip="192.0.2.10",
        dst_ip="198.51.100.80",
        dst_port=80,
        info="HTTP POST /login HTTP/1.1",
        payload_preview="username=alice&password=example-secret-value",
    )
    alerts = det.analyze(cred_http, timestamp=base + 1.0)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "cleartext_http"
    assert alerts[0]["severity"] == "high"

    # HTTPS (443) -> cleartext_http kuralını tetiklememeli
    https_pkt = make_packet(
        protocol="HTTPS",
        src_ip="192.0.2.10",
        dst_ip="198.51.100.80",
        dst_port=443,
        payload_preview="password=example",
    )
    assert det.analyze(https_pkt, timestamp=base + 2.0) == []


def test_icmp_sweep_and_flood_rules(make_packet):
    det = AnomalyDetector(cooldown_seconds=15.0)
    base = 1_700_000_400.0

    # Echo Reply (type=0) hiçbir zaman sweep/flood üretmemeli
    reply_alerts = []
    for i in range(60):
        pkt = make_packet(
            protocol="ICMP",
            icmp_type=0,
            src_ip="203.0.113.10",
            dst_ip=f"198.51.100.{(i % 20) + 1}",
            src_port=None,
            dst_port=None,
            tcp_flags="",
        )
        reply_alerts.extend(det.analyze(pkt, timestamp=base + i * 0.05))
    assert reply_alerts == []

    # ICMP Sweep: 10 sn içinde >10 farklı hedefe Echo Request (type=8)
    sweep_alerts = []
    for i in range(1, 13):
        pkt = make_packet(
            protocol="ICMP",
            icmp_type=8,
            src_ip="192.0.2.50",
            dst_ip=f"198.51.100.{i}",
            src_port=None,
            dst_port=None,
            tcp_flags="",
        )
        sweep_alerts.extend(det.analyze(pkt, timestamp=base + 10.0 + i * 0.1))
    assert any(a["rule_id"] == "icmp_sweep" and a["severity"] == "high" for a in sweep_alerts)

    # ICMP Flood: 5 sn içinde aynı hedefe >50 Echo Request (type=8)
    flood_alerts = []
    for i in range(55):
        pkt = make_packet(
            protocol="ICMP",
            icmp_type=8,
            src_ip="192.0.2.60",
            dst_ip="203.0.113.77",
            src_port=None,
            dst_port=None,
            tcp_flags="",
        )
        flood_alerts.extend(det.analyze(pkt, timestamp=base + 20.0 + i * 0.05))
    assert any(a["rule_id"] == "icmp_flood" and a["severity"] == "high" for a in flood_alerts)


def test_dns_tunneling_fires_and_normal_or_reverse_dns_ignored(make_packet):
    det = AnomalyDetector(cooldown_seconds=15.0)
    base = 1_700_000_500.0

    # Normal sorgu -> uyarı yok
    normal = make_packet(
        protocol="DNS",
        dns_qr=0,
        dns_query="www.example.com",
        src_ip="192.0.2.10",
        dst_ip="203.0.113.53",
        dst_port=53,
        tcp_flags="",
    )
    assert det.analyze(normal, timestamp=base) == []

    # Ters DNS (.in-addr.arpa) -> uzun etiket olsa da atlanmalı
    reverse_v4 = make_packet(
        protocol="DNS",
        dns_qr=0,
        dns_query="a" * 45 + ".2.0.192.in-addr.arpa",
        src_ip="192.0.2.10",
        dst_ip="203.0.113.53",
        dst_port=53,
        tcp_flags="",
    )
    assert det.analyze(reverse_v4, timestamp=base + 1.0) == []

    # IPv6 ters DNS (.ip6.arpa) -> atlanmalı
    reverse_v6 = make_packet(
        protocol="DNS",
        dns_qr=0,
        dns_query=("0." * 32) + "8.b.d.0.1.0.0.2.ip6.arpa",
        src_ip="192.0.2.10",
        dst_ip="203.0.113.53",
        dst_port=53,
        tcp_flags="",
    )
    assert det.analyze(reverse_v6, timestamp=base + 2.0) == []

    # Yüksek entropili alt alan adı (>=20 karakter, >4.0 bit/karakter) -> dns_tunnel
    high_entropy = make_packet(
        protocol="DNS",
        dns_qr=0,
        dns_query="aB3dE5fG7hJ9kL2mN4pQ6rS8t.example.org",
        src_ip="192.0.2.20",
        dst_ip="203.0.113.53",
        dst_port=53,
        tcp_flags="",
    )
    alerts_ent = det.analyze(high_entropy, timestamp=base + 3.0)
    assert len(alerts_ent) == 1
    assert alerts_ent[0]["rule_id"] == "dns_tunnel"
    assert alerts_ent[0]["severity"] == "medium"

    # 45 karakterlik uzun etiket (>40 karakter) -> dns_tunnel
    long_label = make_packet(
        protocol="DNS",
        dns_qr=0,
        dns_query=("a" * 45) + ".sub.example.com",
        src_ip="192.0.2.21",
        dst_ip="203.0.113.53",
        dst_port=53,
        tcp_flags="",
    )
    alerts_long = det.analyze(long_label, timestamp=base + 4.0)
    assert len(alerts_long) == 1
    assert alerts_long[0]["rule_id"] == "dns_tunnel"
