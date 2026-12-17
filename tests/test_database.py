"""
SQLite oturum geçmişi (`backend/database.py`) ve `/api/history*` uç noktaları testleri.
"""

from __future__ import annotations

from pathlib import Path

from scapy.all import IP, TCP, Ether, wrpcap  # type: ignore[import-untyped]

from backend import main as main_mod
from tests.conftest import DST_MAC, SRC_MAC, build_synthetic_pcap_packets


def test_database_roundtrip_order_and_json_decoding(tmp_db):
    id1 = tmp_db.save_session(
        created_at="2026-01-01 10:00:00",
        ended_at="2026-01-01 10:05:00",
        source="Wi-Fi (192.0.2.10)",
        source_type="live",
        total_packets=42,
        protocol_counts={"TCP": 30, "DNS": 12},
        alert_count=1,
        alerts=[{"id": 1, "rule_id": "syn_scan", "severity": "critical", "src_ip": "192.0.2.10"}],
        top_talkers=[{"ip": "192.0.2.10", "packets": 42}],
        ai_summary="- **Özet:** Normal trafik + 1 tarama.",
    )
    id2 = tmp_db.save_session(
        created_at="2026-01-01 11:00:00",
        ended_at="2026-01-01 11:01:00",
        source="PCAP: sample.pcap",
        source_type="pcap",
        total_packets=100,
        protocol_counts={"ICMP": 100},
        alert_count=250,
        alerts=[{"id": i, "rule_id": "icmp_flood"} for i in range(250)],
        top_talkers=[{"ip": "198.51.100.5", "packets": 100}],
        ai_summary=None,
    )

    # Liste en yeniden en eskiye sıralı ve ağır JSON sütunları hariç olmalı
    listed = tmp_db.list_sessions()
    assert [s["id"] for s in listed] == [id2, id1]
    assert "protocol_counts" not in listed[0]
    assert "alerts" not in listed[0]
    assert "top_talkers" not in listed[0]
    assert "ai_summary" not in listed[0]

    # Detay kaydı JSON sütunlarını çözer ve uyarıları 200 ile sınırlar
    rec2 = tmp_db.get_session(id2)
    assert rec2 is not None
    assert rec2["source_type"] == "pcap"
    assert rec2["protocol_counts"] == {"ICMP": 100}
    assert rec2["top_talkers"] == [{"ip": "198.51.100.5", "packets": 100}]
    assert len(rec2["alerts"]) == 200
    assert rec2["ai_summary"] is None

    rec1 = tmp_db.get_session(id1)
    assert rec1 is not None
    assert rec1["ai_summary"] == "- **Özet:** Normal trafik + 1 tarama."

    # Bilinmeyen ID
    assert tmp_db.get_session(999999) is None
    assert tmp_db.delete_session(999999) is False

    # Silme
    assert tmp_db.delete_session(id1) is True
    assert tmp_db.get_session(id1) is None
    assert [s["id"] for s in tmp_db.list_sessions()] == [id2]


def test_history_api_endpoints_and_auto_saves(client, tmp_path: Path):
    # Başlangıçta geçmiş boş
    r_empty = client.get("/api/history")
    assert r_empty.status_code == 200
    assert r_empty.json() == {"ok": True, "sessions": []}

    # Boş oturumda manuel kaydetme 400 dönmeli
    r_save_empty = client.post("/api/history/save")
    assert r_save_empty.status_code == 400

    # 1) PCAP yükleme otomatik oturum kaydı oluşturmalı
    pcap_path = tmp_path / "hist_sample.pcap"
    wrpcap(str(pcap_path), build_synthetic_pcap_packets())
    up = client.post(
        "/api/pcap/upload?filename=hist_sample.pcap",
        content=pcap_path.read_bytes(),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert up.status_code == 200
    pcap_session_id = up.json()["saved_session_id"]
    assert isinstance(pcap_session_id, int)

    # 2) AI yanıtı kaydedilmişken manuel kaydetme ai_summary alanını doldurmalı
    main_mod._record_last_ai_analysis(
        {"ok": True, "answer": "Test AI özeti", "model": "llama3.2", "provider": "ollama"},
        mode="soc",
        provider="ollama",
        kind="chat",
    )
    r_manual = client.post("/api/history/save")
    assert r_manual.status_code == 200
    manual_id = r_manual.json()["id"]
    assert r_manual.json()["session"]["ai_summary"] == "Test AI özeti"

    # 3) Canlı yakalama durdurulduğunda (>0 paket) otomatik kayıt oluşmalı
    main_mod.sniffer.clear()
    main_mod.sniffer._is_running = True
    main_mod.sniffer._source_kind = "live"
    main_mod.sniffer._interface_label = "Test Adapter (192.0.2.10)"
    main_mod.sniffer._record_packet(
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=50001, dport=443, flags="S")
    )
    r_stop = client.post("/api/sniffer/stop")
    assert r_stop.status_code == 200
    live_id = r_stop.json()["saved_session_id"]
    assert isinstance(live_id, int)

    # Zaten durmuşken tekrar stop -> yeni kayıt eklememeli
    r_stop2 = client.post("/api/sniffer/stop")
    assert r_stop2.status_code == 200
    assert r_stop2.json()["saved_session_id"] is None

    # Liste en yeniden en eskiye
    r_list = client.get("/api/history")
    ids = [s["id"] for s in r_list.json()["sessions"]]
    assert ids == [live_id, manual_id, pcap_session_id]

    # Detay + 404 kontrolü
    r_get = client.get(f"/api/history/{live_id}")
    assert r_get.status_code == 200
    assert r_get.json()["session"]["source_type"] == "live"
    assert r_get.json()["session"]["total_packets"] == 1

    assert client.get("/api/history/999999").status_code == 404

    # Silme + 404 kontrolü
    r_del = client.delete(f"/api/history/{manual_id}")
    assert r_del.status_code == 200
    assert r_del.json()["deleted_id"] == manual_id
    assert client.delete(f"/api/history/{manual_id}").status_code == 404

    # LocalOnlyMiddleware yeni uç noktaları da korumalı
    evil = {"Origin": "https://evil.example"}
    assert client.get("/api/history", headers=evil).status_code == 403
    assert client.get(f"/api/history/{live_id}", headers=evil).status_code == 403
    assert client.post("/api/history/save", headers=evil).status_code == 403
    assert client.delete(f"/api/history/{live_id}", headers=evil).status_code == 403
