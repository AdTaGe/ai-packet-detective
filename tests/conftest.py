"""
Pytest ortak fixture ve sentetik paket yardımcıları.

Tüm testler tamamen çevrimdışıdır:
    - İnternet, Npcap, yönetici yetkisi veya Gemini API anahtarı gerektirmez.
    - Yalnızca RFC 5737 dokümantasyon IP'leri (192.0.2.x, 198.51.100.x, 203.0.113.x),
      RFC 2606 alan adları (example.com, example.org) ve yerel yönetimli MAC adresleri
      (02:00:...) kullanılır.
    - Her test geçici SQLite veritabanı (`tmp_path`) ve devre dışı webhook bildiricisi
      kullanır; gerçek `data/history.db` dosyasına asla dokunulmaz.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable

import pytest
from fastapi.testclient import TestClient
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw  # type: ignore[import-untyped]

# Proje kök dizinini import yoluna ekle
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend import main as main_mod  # noqa: E402
from backend.database import SessionHistoryDB  # noqa: E402
from backend.notifier import WebhookNotifier  # noqa: E402

SRC_MAC = "02:00:00:00:00:01"
DST_MAC = "02:00:00:00:00:02"
SPOOF_MAC = "02:00:00:00:00:99"


@pytest.fixture(autouse=True)
def isolated_app_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """
    Her test için izole geçici DB, geçici dosya çıkarma dizini, devre dışı webhook
    bildiricisi ve temiz sniffer durumu sağlar. Gerçek `data/` dizinine asla yazılmaz.
    """
    test_db = SessionHistoryDB(tmp_path / "test_history.db")
    stub_notifier = WebhookNotifier(webhook_url="")
    orig_extracted_dir = main_mod.sniffer.carver.output_dir

    monkeypatch.setattr(main_mod, "history_db", test_db)
    monkeypatch.setattr(main_mod, "notifier", stub_notifier)
    monkeypatch.setattr(main_mod, "_last_ai_analysis", None)
    main_mod.sniffer.carver.set_output_dir(tmp_path / "extracted")
    main_mod.sniffer.clear()
    main_mod.sniffer.reload_rules()
    main_mod.threat_intel.clear_cache()

    try:
        yield test_db
    finally:
        main_mod.sniffer.clear()
        main_mod.sniffer.carver.set_output_dir(orig_extracted_dir)
        test_db.close()


@pytest.fixture
def tmp_db(tmp_path: Path):
    """Birim testleri için geçici dizinde bağımsız SQLite veritabanı."""
    db = SessionHistoryDB(tmp_path / "unit_history.db")
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def client():
    """LocalOnlyMiddleware ile uyumlu `127.0.0.1` Host başlığına sahip FastAPI TestClient."""
    with TestClient(main_mod.app, base_url="http://127.0.0.1") as test_client:
        yield test_client


@pytest.fixture
def make_packet() -> Callable[..., dict[str, Any]]:
    """Ayrıştırılmış paket sözlüğü üreten sentetik yardımcı."""
    counter = {"n": 0}

    def _build(**overrides: Any) -> dict[str, Any]:
        counter["n"] += 1
        pkt: dict[str, Any] = {
            "id": counter["n"],
            "timestamp": "12:00:00.000",
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.20",
            "src_port": 50000,
            "dst_port": 443,
            "protocol": "HTTPS",
            "length": 64,
            "tcp_flags": "SYN",
            "info": "HTTPS (TLS) [SYN] -> 443",
            "payload_preview": "",
            "src_mac": SRC_MAC,
            "dst_mac": DST_MAC,
            "arp_op": None,
            "dns_query": "",
            "dns_qr": None,
            "icmp_type": None,
            "icmp_code": None,
            "ttl": 64,
            "has_alert": False,
            "alert_ids": [],
        }
        pkt.update(overrides)
        return pkt

    return _build


def set_pkt_time(pkt: Any, ts: float) -> Any:
    """Scapy paketine deterministik yakalama zamanı atar."""
    pkt.time = ts
    return pkt


def build_synthetic_pcap_packets() -> list[Any]:
    """
    RFC 5737 IP'leri, example.com/example.org alan adları ve 02:00:... MAC'lerle
    çeşitli protokoller + IDS uyarıları içeren sentetik Scapy paket listesi üretir.
    """
    base_ts = 1_700_000_000.0
    pkts: list[Any] = []
    t = base_ts

    # 1) HTTPS (TCP 443), UDP (NTP 123), QUIC (UDP 443) ve ARP
    pkts.append(
        set_pkt_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.10", dst="198.51.100.20")
            / TCP(sport=50000, dport=443, flags="S"),
            t,
        )
    )
    t += 0.05
    pkts.append(
        set_pkt_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.10", dst="198.51.100.21")
            / UDP(sport=51000, dport=123)
            / Raw(b"ntp-sample"),
            t,
        )
    )
    t += 0.05
    pkts.append(
        set_pkt_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.12", dst="198.51.100.22")
            / UDP(sport=52000, dport=443)
            / Raw(b"\xc0\x00\x00\x00\x01"),
            t,
        )
    )
    t += 0.05
    pkts.append(
        set_pkt_time(
            Ether(src=SRC_MAC, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, psrc="192.0.2.10", pdst="192.0.2.1", hwsrc=SRC_MAC),
            t,
        )
    )

    # 2) Normal DNS (www.example.com) — uyarı üretmemeli
    t += 0.05
    pkts.append(
        set_pkt_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.10", dst="203.0.113.53")
            / UDP(sport=53001, dport=53)
            / DNS(rd=1, qr=0, qd=DNSQR(qname="www.example.com")),
            t,
        )
    )

    # 3) Ters DNS (.in-addr.arpa) — uzun olsa bile atlanmalı
    t += 0.05
    pkts.append(
        set_pkt_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.10", dst="203.0.113.53")
            / UDP(sport=53002, dport=53)
            / DNS(rd=1, qr=0, qd=DNSQR(qname="a" * 45 + ".2.0.192.in-addr.arpa")),
            t,
        )
    )

    # 4) DNS tünelleme göstergesi -> dns_tunnel uyarısı
    t += 0.05
    tunnel_label = "a9Z3kQ7mX2pL8vR4wN6bT1cF5jH0yD8sG3uE7iO2qW9x"
    pkts.append(
        set_pkt_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.15", dst="203.0.113.53")
            / UDP(sport=53003, dport=53)
            / DNS(rd=1, qr=0, qd=DNSQR(qname=f"{tunnel_label}.example.org")),
            t,
        )
    )

    # 5) ICMP Echo Reply (type=0) — uyarı üretmemeli
    for i in range(1, 16):
        t += 0.02
        pkts.append(
            set_pkt_time(
                Ether(src=DST_MAC, dst=SRC_MAC)
                / IP(src="203.0.113.90", dst=f"198.51.100.{i}")
                / ICMP(type=0, code=0),
                t,
            )
        )

    # 6) ICMP Sweep: 192.0.2.50 -> 12 farklı hedef (10 sn içinde >10)
    for i in range(1, 13):
        t += 0.1
        pkts.append(
            set_pkt_time(
                Ether(src=SRC_MAC, dst=DST_MAC)
                / IP(src="192.0.2.50", dst=f"198.51.100.{100 + i}")
                / ICMP(type=8, code=0),
                t,
            )
        )

    # 7) ICMP Flood: 192.0.2.60 -> 203.0.113.77 (5 sn içinde 55 echo request > 50)
    for _ in range(55):
        t += 0.05
        pkts.append(
            set_pkt_time(
                Ether(src=SRC_MAC, dst=DST_MAC)
                / IP(src="192.0.2.60", dst="203.0.113.77")
                / ICMP(type=8, code=0),
                t,
            )
        )

    return pkts
