"""
Follow Stream (`reconstruct_stream`), paket inceleme (`/inspect`), konuşma takibi (`/stream`),
trafik zaman çizelgesi (`/api/timeline`) ve talep üzerine ters DNS (`/api/rdns/{ip}`) testleri.

Tamamen çevrimdışıdır; dış ağ çağrısı yapılmaz.
"""

from __future__ import annotations

import socket
from pathlib import Path

import pytest
from scapy.all import ARP, IP, TCP, UDP, Ether, IPv6, Raw, wrpcap  # type: ignore[import-untyped]

from backend import main as main_mod
from backend.parser import DEFAULT_STREAM_MAX_BYTES, reconstruct_stream
from tests.conftest import DST_MAC, SRC_MAC, set_pkt_time


def _build_http_exchange_packets() -> list:
    """192.0.2.10:50000 <-> 198.51.100.20:80 HTTP akışı + tekrar gönderim + ilgisiz paket."""
    c_ip, s_ip = "192.0.2.10", "198.51.100.20"
    c_port, s_port = 50000, 80
    req_bytes = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    resp_bytes = b"HTTP/1.1 200 OK\r\n\r\nhello"

    return [
        # El sıkışma (SYN, SYN-ACK, ACK)
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=c_ip, dst=s_ip)
        / TCP(sport=c_port, dport=s_port, seq=100, flags="S"),
        Ether(src=DST_MAC, dst=SRC_MAC)
        / IP(src=s_ip, dst=c_ip)
        / TCP(sport=s_port, dport=c_port, seq=200, ack=101, flags="SA"),
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=c_ip, dst=s_ip)
        / TCP(sport=c_port, dport=s_port, seq=101, ack=201, flags="A"),
        # İlgisiz başka konuşma — dışlanmalı
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.99", dst="203.0.113.80")
        / TCP(sport=60000, dport=80, seq=1, flags="PA")
        / Raw(b"UNRELATED TRAFFIC"),
        # İstemci isteği
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=c_ip, dst=s_ip)
        / TCP(sport=c_port, dport=s_port, seq=101, ack=201, flags="PA")
        / Raw(req_bytes),
        # Aynı isteğin birebir tekrar gönderimi (retransmission) — iki kez eklenmemeli
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=c_ip, dst=s_ip)
        / TCP(sport=c_port, dport=s_port, seq=101, ack=201, flags="PA")
        / Raw(req_bytes),
        # Sunucu yanıtı
        Ether(src=DST_MAC, dst=SRC_MAC)
        / IP(src=s_ip, dst=c_ip)
        / TCP(sport=s_port, dport=c_port, seq=201, ack=101 + len(req_bytes), flags="PA")
        / Raw(resp_bytes),
    ]


def test_reconstruct_tcp_http_stream_dedup_and_isolation():
    pkts = _build_http_exchange_packets()
    # Hedef olarak sunucu yanıtını versek bile istemci SYN'den doğru tespit edilmeli
    stream = reconstruct_stream(pkts[-1], pkts)

    assert stream["protocol"] == "TCP"
    assert stream["client"] == "192.0.2.10:50000"
    assert stream["server"] == "198.51.100.20:80"
    assert stream["packet_count"] == 6  # ilgisiz 1 paket hariç
    assert stream["truncated"] is False
    assert len(stream["segments"]) == 2

    assert stream["segments"][0]["dir"] == "client"
    assert stream["segments"][0]["text"] == "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    assert stream["segments"][1]["dir"] == "server"
    assert stream["segments"][1]["text"] == "HTTP/1.1 200 OK\r\n\r\nhello"
    assert "UNRELATED" not in "".join(s["text"] for s in stream["segments"])


def test_reconstruct_udp_and_ipv6_stream():
    udp_pkts = [
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="203.0.113.10")
        / UDP(sport=40000, dport=9000)
        / Raw(b"ping-1 "),
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="203.0.113.10")
        / UDP(sport=40000, dport=9000)
        / Raw(b"ping-2"),
        Ether(src=DST_MAC, dst=SRC_MAC)
        / IP(src="203.0.113.10", dst="192.0.2.10")
        / UDP(sport=9000, dport=40000)
        / Raw(b"pong"),
    ]
    stream = reconstruct_stream(udp_pkts[0], udp_pkts)
    assert stream["protocol"] == "UDP"
    assert stream["client"] == "192.0.2.10:40000"
    assert stream["server"] == "203.0.113.10:9000"
    assert len(stream["segments"]) == 2
    # Ardışık aynı yönlü parçalar tek segmentte birleşmeli
    assert stream["segments"][0] == {"dir": "client", "text": "ping-1 ping-2", "bytes": 13}
    assert stream["segments"][1] == {"dir": "server", "text": "pong", "bytes": 4}

    # IPv6 TCP akışı
    v6_pkt = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=44444, dport=8080, seq=1, flags="PA")
        / Raw(b"hello-v6")
    )
    v6_stream = reconstruct_stream(v6_pkt, [v6_pkt])
    assert v6_stream["client"] == "[2001:db8::1]:44444"
    assert v6_stream["server"] == "[2001:db8::2]:8080"
    assert v6_stream["segments"][0]["text"] == "hello-v6"


def test_reconstruct_stream_control_chars_and_cap_truncation():
    # Kontrol baytları '.' olmalı; \n \r \t korunmalı
    ctrl_pkt = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=50001, dport=80, seq=1, flags="PA")
        / Raw(b"A\x00\x07\x1bB\tC\r\nD\x7f")
    )
    ctrl_stream = reconstruct_stream(ctrl_pkt, [ctrl_pkt])
    assert ctrl_stream["segments"][0]["text"] == "A...B\tC\r\nD."

    # 256 KB üst sınırında kesme (truncation)
    chunk_size = 64 * 1024
    big_pkts = [
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=50002, dport=80, seq=1 + i * chunk_size, flags="PA")
        / Raw(b"X" * chunk_size)
        for i in range(5)  # 320 KB > 256 KB
    ]
    big_stream = reconstruct_stream(big_pkts[0], big_pkts)
    assert big_stream["truncated"] is True
    assert big_stream["total_bytes"] == DEFAULT_STREAM_MAX_BYTES
    assert len(big_stream["segments"]) == 1
    assert big_stream["segments"][0]["bytes"] == DEFAULT_STREAM_MAX_BYTES


def test_reconstruct_stream_rejects_non_tcp_udp():
    arp_pkt = Ether(src=SRC_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1, psrc="192.0.2.10", pdst="192.0.2.1", hwsrc=SRC_MAC
    )
    with pytest.raises(ValueError):
        reconstruct_stream(arp_pkt, [arp_pkt])


def test_inspect_stream_timeline_and_rdns_endpoints(client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Zaman çizelgesinde boşluk (gap) testi için t=100, t=100, t=103 zaman damgalı sentetik PCAP
    base_ts = 1_700_000_100.0
    http_pkts = _build_http_exchange_packets()
    arp_pkt = Ether(src=SRC_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1, psrc="192.0.2.10", pdst="192.0.2.1", hwsrc=SRC_MAC
    )

    pcap_packets = [
        set_pkt_time(http_pkts[0], base_ts),
        set_pkt_time(http_pkts[1], base_ts + 0.1),
        set_pkt_time(http_pkts[2], base_ts + 0.2),
        set_pkt_time(http_pkts[4], base_ts + 3.0),
        set_pkt_time(http_pkts[6], base_ts + 3.2),
        set_pkt_time(arp_pkt, base_ts + 3.4),
    ]
    pcap_path = tmp_path / "phase3_sample.pcap"
    wrpcap(str(pcap_path), pcap_packets)

    upload = client.post(
        "/api/pcap/upload?filename=phase3_sample.pcap",
        content=pcap_path.read_bytes(),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert upload.status_code == 200, upload.text
    assert upload.json()["packets_parsed"] == len(pcap_packets)

    # 1) /api/packets/{id}/inspect -> 200
    insp = client.get("/api/packets/4/inspect")
    assert insp.status_code == 200, insp.text
    insp_body = insp.json()
    assert insp_body["ok"] is True
    assert insp_body["packet"]["id"] == 4
    layer_names = [layer["name"] for layer in insp_body["layers"]]
    assert "Ethernet" in layer_names and "IPv4" in layer_names and "TCP" in layer_names
    assert insp_body["hex"]["length"] > 0 and len(insp_body["hex"]["lines"]) > 0
    assert insp_body["stream"] == {"available": True, "protocol": "TCP"}

    # 2) /api/packets/{id}/stream -> 200
    st = client.get("/api/packets/4/stream")
    assert st.status_code == 200, st.text
    st_body = st.json()
    assert st_body["ok"] is True
    assert st_body["protocol"] == "TCP"
    assert st_body["client"] == "192.0.2.10:50000"
    assert st_body["server"] == "198.51.100.20:80"
    assert len(st_body["segments"]) == 2
    assert "GET / HTTP/1.1" in st_body["segments"][0]["text"]
    assert "200 OK" in st_body["segments"][1]["text"]

    # 3) Bilinmeyen paket kimliği -> 404
    assert client.get("/api/packets/999999/inspect").status_code == 404
    assert client.get("/api/packets/999999/stream").status_code == 404

    # 4) ARP paketi için stream -> 400 (inspect'te stream.available == False)
    arp_insp = client.get("/api/packets/6/inspect")
    assert arp_insp.status_code == 200
    assert arp_insp.json()["stream"] == {"available": False, "protocol": None}
    arp_stream = client.get("/api/packets/6/stream")
    assert arp_stream.status_code == 400
    assert arp_stream.json()["ok"] is False

    # 5) /api/timeline -> boşluklar sıfırla doldurulmuş kovalar
    tl = client.get("/api/timeline")
    assert tl.status_code == 200
    tl_body = tl.json()
    assert tl_body["bucket_seconds"] == 1
    assert tl_body["source"] == "pcap"
    pts = tl_body["points"]
    assert [p["t"] for p in pts] == [1_700_000_100, 1_700_000_101, 1_700_000_102, 1_700_000_103]
    assert [p["packets"] for p in pts] == [3, 0, 0, 3]
    assert pts[1]["bytes"] == 0 and pts[2]["bytes"] == 0 and pts[0]["bytes"] > 0

    # 6) /api/rdns dokümantasyon IP'si için socket.gethostbyaddr ASLA çağrılmamalı
    def _forbid_rdns(_ip: str):
        raise AssertionError("Dokümantasyon/özel IP için socket.gethostbyaddr çağrılmamalı!")

    monkeypatch.setattr(socket, "gethostbyaddr", _forbid_rdns)
    rdns_doc = client.get("/api/rdns/192.0.2.10")
    assert rdns_doc.status_code == 200
    assert rdns_doc.json()["ip"] == "192.0.2.10"
    assert rdns_doc.json()["hostname"] is None
    assert rdns_doc.json()["cached"] is False

    # Geçersiz IP -> 400
    rdns_bad = client.get("/api/rdns/not-an-ip")
    assert rdns_bad.status_code == 400
    assert rdns_bad.json()["ok"] is False

    # Mock genel IP -> önbellekleme + sniffer alan adı haritasına kayıt
    calls = 0

    def _fake_rdns(ip: str):
        nonlocal calls
        calls += 1
        return ("dns.example.com.", [], [ip])

    monkeypatch.setattr(socket, "gethostbyaddr", _fake_rdns)
    r1 = client.get("/api/rdns/8.8.8.8")
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["hostname"] == "dns.example.com"
    assert d1["source"] == "rdns"
    assert d1["cached"] is False
    assert calls == 1
    assert main_mod.sniffer.get_hostname("8.8.8.8") == {"hostname": "dns.example.com", "source": "rdns"}

    r2 = client.get("/api/rdns/8.8.8.8")
    assert r2.status_code == 200
    assert r2.json()["cached"] is True
    assert calls == 1

    # 7) LocalOnlyMiddleware tüm yeni uç noktalarda yabancı Origin'i engellemeli
    evil = {"Origin": "https://evil.example"}
    for path in (
        "/api/timeline",
        "/api/rdns/192.0.2.10",
        "/api/packets/4/inspect",
        "/api/packets/4/stream",
    ):
        res = client.get(path, headers=evil)
        assert res.status_code == 403, (path, res.status_code)


def test_timeline_merges_wide_span_into_rates(client):
    # 1200 saniyelik aralık (>600 sn) -> bucket_seconds == 2 ve oran/sn hesaplanmalı
    p1 = Ether(src=SRC_MAC, dst=DST_MAC) / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=50000, dport=443, flags="S")
    p2 = Ether(src=SRC_MAC, dst=DST_MAC) / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=50000, dport=443, flags="A")
    main_mod.sniffer._record_packet(p1, capture_time=1_700_000_000.0)
    main_mod.sniffer._record_packet(p2, capture_time=1_700_001_199.0)

    res = client.get("/api/timeline")
    assert res.status_code == 200
    body = res.json()
    assert body["bucket_seconds"] == 2
    assert len(body["points"]) == 600
    assert body["points"][0]["packets"] == 0.5
    assert body["points"][-1]["packets"] == 0.5
    assert body["points"][1]["packets"] == 0.0

