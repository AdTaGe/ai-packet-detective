"""
PCAP yükleme, doğrulama ve dışa aktarım gidiş-dönüş testleri (çevrimdışı, tmp_path).
"""

from __future__ import annotations

import io
from pathlib import Path

from scapy.all import rdpcap, wrpcap  # type: ignore[import-untyped]

from backend import main as main_mod
from backend.pcap_handler import MAX_PCAP_BYTES
from tests.conftest import build_synthetic_pcap_packets


def test_pcap_upload_and_export_roundtrip(client, tmp_path: Path):
    sample_packets = build_synthetic_pcap_packets()
    pcap_path = tmp_path / "synthetic_capture.pcap"
    wrpcap(str(pcap_path), sample_packets)

    upload = client.post(
        "/api/pcap/upload?filename=synthetic_capture.pcap",
        content=pcap_path.read_bytes(),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert upload.status_code == 200, upload.text
    data = upload.json()
    assert data["ok"] is True
    assert data["packets_total"] == len(sample_packets)
    assert data["packets_parsed"] == len(sample_packets)
    assert data["source_label"] == "PCAP: synthetic_capture.pcap"
    assert data["alerts"] >= 3

    report = main_mod.sniffer.get_report_data()
    rule_ids = {a["rule_id"] for a in report["alerts"]}
    assert {"icmp_sweep", "icmp_flood", "dns_tunnel"}.issubset(rule_ids)

    # Dışa aktarım gidiş-dönüşü aynı paket sayısını korumalı
    exp = client.get("/api/pcap/export")
    assert exp.status_code == 200
    assert "application/vnd.tcpdump.pcap" in exp.headers.get("content-type", "")
    assert ".pcap" in exp.headers.get("content-disposition", "")

    reloaded = rdpcap(io.BytesIO(exp.content))
    assert len(reloaded) == len(sample_packets)


def test_pcap_rejections_empty_garbage_extension_and_oversize(client):
    # Boş oturumda dışa aktarım -> 404
    assert client.get("/api/pcap/export").status_code == 404

    # Geçersiz/çöp içerik -> 400
    r_garbage = client.post(
        "/api/pcap/upload?filename=bad.pcap",
        content=b"not a valid pcap stream 1234567890",
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r_garbage.status_code == 400
    assert r_garbage.json()["ok"] is False

    # Desteklenmeyen uzantı -> 400
    r_ext = client.post(
        "/api/pcap/upload?filename=notes.txt",
        content=b"\xd4\xc3\xb2\xa1" + b"\x00" * 32,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r_ext.status_code == 400

    # 50 MB üzeri -> 413
    r_huge = client.post(
        "/api/pcap/upload?filename=huge.pcap",
        content=b"\xd4\xc3\xb2\xa1" + b"\x00" * 32,
        headers={
            "Content-Type": "application/octet-stream",
            "Content-Length": str(MAX_PCAP_BYTES + 2048),
        },
    )
    assert r_huge.status_code == 413
    assert "50 MB" in r_huge.json()["error"]
