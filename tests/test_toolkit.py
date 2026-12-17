"""
AI Paket Dedektifi — Çevrimdışı Araç Takımı Test Paketi.

İnternet, Npcap, yönetici yetkisi veya Gemini API anahtarı gerektirmez.
Kapsam:
    - PCAP yükleme (counts/alerts/source_label), boyut/biçim reddi ve dışa aktarım gidiş-dönüşü
    - Yeni IDS kuralları (ICMP Sweep, ICMP Flood, DNS Tünelleme + normal DNS / ters DNS / echo reply)
    - Oturum raporu dışa aktarımı (JSON, CSV, Markdown + geçersiz biçim + AI analizi kaydı)
    - IP Tehdit İstihbaratı (özel IP ağ çağrısı yapmaz, geçersiz IP reddi, mock genel IP + önbellek)
    - Yerel Ollama sağlayıcısı (erişilemez -> OLLAMA_UNAVAILABLE, mock başarılı yanıt)
    - LocalOnlyMiddleware (Origin: https://evil.example yeni uç noktalarda da engellenir)

Kullanım (proje kökünden):
    venv\\Scripts\\python.exe tests\\test_toolkit.py
"""

from __future__ import annotations

import csv
import io
import json
import os
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any, Callable

# Proje kökünü import yoluna ekle
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402
from scapy.all import (  # noqa: E402, I001
    ARP,
    DNS,
    DNSQR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    Raw,
    rdpcap,
    wrpcap,
)

from backend import main as main_mod  # noqa: E402
from backend.anomaly_detector import AnomalyDetector  # noqa: E402
from backend.pcap_handler import MAX_PCAP_BYTES  # noqa: E402

SRC_MAC = "02:00:00:00:00:01"
DST_MAC = "02:00:00:00:00:02"
SPOOF_MAC = "02:00:00:00:00:99"

passed = 0


def run_test(name: str, fn: Callable[[], None]) -> None:
    global passed
    fn()
    passed += 1
    print(f"[GEÇTİ] {name}")


def _set_time(pkt: Any, ts: float) -> Any:
    pkt.time = ts
    return pkt


def build_sample_packets() -> list[Any]:
    """
    RFC 5737 dokümantasyon IP'leri ve yerel yönetimli MAC'lerle sentetik trafik üretir:
    TCP, UDP, normal DNS, tünelleme DNS, ICMP sweep, ICMP flood, ICMP echo reply ve ARP.
    """
    base_ts = 1_700_000_000.0
    pkts: list[Any] = []
    t = base_ts

    # 1) Normal TCP + UDP + ARP paketleri
    pkts.append(
        _set_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.10", dst="198.51.100.20")
            / TCP(sport=50000, dport=443, flags="S"),
            t,
        )
    )
    t += 0.05
    pkts.append(
        _set_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.10", dst="198.51.100.21")
            / UDP(sport=51000, dport=123)
            / Raw(b"ntp-sample"),
            t,
        )
    )
    t += 0.05
    pkts.append(
        _set_time(
            Ether(src=SRC_MAC, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, psrc="192.0.2.10", pdst="192.0.2.1", hwsrc=SRC_MAC),
            t,
        )
    )

    # 2) Normal DNS sorgusu (www.example.com) — uyarı tetiklememeli
    t += 0.05
    pkts.append(
        _set_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.10", dst="203.0.113.53")
            / UDP(sport=53001, dport=53)
            / DNS(rd=1, qr=0, qd=DNSQR(qname="www.example.com")),
            t,
        )
    )

    # 3) Ters DNS sorgusu (.in-addr.arpa) — uzun olsa bile atlanmalı
    t += 0.05
    pkts.append(
        _set_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.10", dst="203.0.113.53")
            / UDP(sport=53002, dport=53)
            / DNS(rd=1, qr=0, qd=DNSQR(qname="a" * 45 + ".2.0.192.in-addr.arpa")),
            t,
        )
    )

    # 4) DNS tünelleme sorgusu (uzun + yüksek entropili alt alan adı) -> dns_tunnel uyarısı
    t += 0.05
    tunnel_label = "a9Z3kQ7mX2pL8vR4wN6bT1cF5jH0yD8sG3uE7iO2qW9x"
    pkts.append(
        _set_time(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src="192.0.2.15", dst="203.0.113.53")
            / UDP(sport=53003, dport=53)
            / DNS(rd=1, qr=0, qd=DNSQR(qname=f"{tunnel_label}.exfil.example")),
            t,
        )
    )

    # 5) ICMP Echo Reply'lar (type=0) — 15 farklı hedefe olsa bile sweep/flood tetiklememeli
    for i in range(1, 16):
        t += 0.02
        pkts.append(
            _set_time(
                Ether(src=DST_MAC, dst=SRC_MAC)
                / IP(src="203.0.113.90", dst=f"198.51.100.{i}")
                / ICMP(type=0, code=0),
                t,
            )
        )

    # 6) ICMP Sweep: 192.0.2.50 -> 12 farklı hedef (10 sn içinde >10 hedef)
    for i in range(1, 13):
        t += 0.1
        pkts.append(
            _set_time(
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
            _set_time(
                Ether(src=SRC_MAC, dst=DST_MAC)
                / IP(src="192.0.2.60", dst="203.0.113.77")
                / ICMP(type=8, code=0),
                t,
            )
        )

    return pkts


def main() -> None:
    # TestClient Host başlığını 127.0.0.1 yapmak için base_url zorunlu (LocalOnlyMiddleware)
    with TestClient(main_mod.app, base_url="http://127.0.0.1") as client:
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = Path(tmpdir) / "synthetic_test.pcap"
            sample_packets = build_sample_packets()
            wrpcap(str(pcap_path), sample_packets)
            pcap_bytes = pcap_path.read_bytes()

            # ------------------------------------------------------------------
            # 1. Boş oturumda PCAP dışa aktarımı 404 dönmeli
            # ------------------------------------------------------------------
            def test_export_empty_404() -> None:
                res = client.post("/api/sniffer/clear")
                assert res.status_code == 200 and res.json()["ok"] is True
                exp = client.get("/api/pcap/export")
                assert exp.status_code == 404, exp.status_code
                body = exp.json()
                assert body["ok"] is False and body["error"], body

            run_test("PCAP export boş oturumda 404 döner", test_export_empty_404)

            # ------------------------------------------------------------------
            # 2. Geçersiz içerik, geçersiz uzantı ve 50 MB üzeri yükleme reddi
            # ------------------------------------------------------------------
            def test_upload_rejections() -> None:
                # Çöp içerik -> 400
                r_bad = client.post(
                    "/api/pcap/upload?filename=garbage.pcap",
                    content=b"bu bir pcap dosyasi degil 1234567890",
                    headers={"Content-Type": "application/octet-stream"},
                )
                assert r_bad.status_code == 400, (r_bad.status_code, r_bad.text)
                assert r_bad.json()["ok"] is False and r_bad.json()["error"]

                # Desteklenmeyen uzantı -> 400
                r_ext = client.post(
                    "/api/pcap/upload?filename=not_a_pcap.txt",
                    content=pcap_bytes,
                    headers={"Content-Type": "application/octet-stream"},
                )
                assert r_ext.status_code == 400, (r_ext.status_code, r_ext.text)

                # 50 MB üzeri -> 413 (Content-Length üzerinden erken red)
                r_big = client.post(
                    "/api/pcap/upload?filename=huge.pcap",
                    content=b"\xd4\xc3\xb2\xa1" + b"\x00" * 32,
                    headers={
                        "Content-Type": "application/octet-stream",
                        "Content-Length": str(MAX_PCAP_BYTES + 1024),
                    },
                )
                assert r_big.status_code == 413, (r_big.status_code, r_big.text)
                assert r_big.json()["ok"] is False and "50 MB" in r_big.json()["error"]

            run_test("PCAP yükleme çöp içerik (400), uzantı (400) ve boyut aşımını (413) reddeder", test_upload_rejections)

            # ------------------------------------------------------------------
            # 3. Geçerli PCAP yükleme -> sayılar, etiket ve IDS uyarıları
            # ------------------------------------------------------------------
            def test_upload_and_alerts() -> None:
                res = client.post(
                    "/api/pcap/upload?filename=synthetic_test.pcap",
                    content=pcap_bytes,
                    headers={"Content-Type": "application/octet-stream"},
                )
                assert res.status_code == 200, (res.status_code, res.text)
                data = res.json()
                assert data["ok"] is True, data
                assert data["packets_total"] == len(sample_packets), data
                assert data["packets_parsed"] == len(sample_packets), data
                assert data["source_label"] == "PCAP: synthetic_test.pcap", data
                assert data["alerts"] >= 3, data

                # İstatistik özeti ve arayüz etiketi
                stats_res = client.get("/api/stats")
                assert stats_res.status_code == 200
                summary = stats_res.json()["summary"]
                assert summary["total_captured_packets"] == len(sample_packets), summary
                assert summary["active_interface"] == "PCAP: synthetic_test.pcap", summary
                assert summary["total_alerts"] >= 3, summary

                # Tetiklenen kural kimliklerini doğrula
                report_data = main_mod.sniffer.get_report_data()
                rule_ids = {a["rule_id"] for a in report_data["alerts"]}
                assert "icmp_sweep" in rule_ids, rule_ids
                assert "icmp_flood" in rule_ids, rule_ids
                assert "dns_tunnel" in rule_ids, rule_ids
                # Echo reply kaynağı (203.0.113.90) uyarı üretmemeli
                assert all(a["src_ip"] != "203.0.113.90" for a in report_data["alerts"]), report_data["alerts"]
                # Normal DNS (www.example.com) ve .in-addr.arpa uyarı üretmemeli
                dns_alerts = [a for a in report_data["alerts"] if a["rule_id"] == "dns_tunnel"]
                assert len(dns_alerts) == 1, dns_alerts
                assert "www.example.com" not in dns_alerts[0]["description"]
                assert "in-addr.arpa" not in dns_alerts[0]["description"]

            run_test("PCAP yükleme sayıları, etiketi ve ICMP/DNS IDS uyarılarını doğru üretir", test_upload_and_alerts)

            # ------------------------------------------------------------------
            # 4. Export gidiş-dönüşü: wrpcap çıktısı rdpcap ile aynı paket sayısını verir
            # ------------------------------------------------------------------
            def test_export_roundtrip() -> None:
                res = client.get("/api/pcap/export")
                assert res.status_code == 200, res.status_code
                assert "application/vnd.tcpdump.pcap" in res.headers.get("content-type", "")
                cd = res.headers.get("content-disposition", "")
                assert "attachment;" in cd and ".pcap" in cd, cd

                reloaded = rdpcap(io.BytesIO(res.content))
                assert len(reloaded) == len(sample_packets), (len(reloaded), len(sample_packets))

            run_test("PCAP export gidiş-dönüşünde paket sayısı korunur", test_export_roundtrip)

            # ------------------------------------------------------------------
            # 5. IDS birim kontrolleri: normal DNS tetiklemez, zaman penceresi capture time kullanır
            # ------------------------------------------------------------------
            def test_ids_precision_rules() -> None:
                det = AnomalyDetector(cooldown_seconds=15.0)
                base = 1_700_010_000.0

                # Normal DNS adı uyarmamalı
                assert det.analyze(
                    {"id": 1, "protocol": "DNS", "dns_qr": 0, "dns_query": "www.example.com", "src_ip": "192.0.2.1"},
                    timestamp=base,
                ) == []

                # IPv6 ters DNS atlanmalı
                assert det.analyze(
                    {
                        "id": 2,
                        "protocol": "DNS",
                        "dns_qr": 0,
                        "dns_query": ("0." * 32) + "8.b.d.0.1.0.0.2.ip6.arpa",
                        "src_ip": "192.0.2.1",
                    },
                    timestamp=base + 1.0,
                ) == []

                # 25 karakterlik yüksek entropili etiket (>4.0 bit/karakter) uyarmalı
                high_ent = "aB3dE5fG7hJ9kL2mN4pQ6rS8t"
                alerts = det.analyze(
                    {
                        "id": 3,
                        "protocol": "DNS",
                        "dns_qr": 0,
                        "dns_query": f"{high_ent}.example.org",
                        "src_ip": "192.0.2.2",
                    },
                    timestamp=base + 2.0,
                )
                assert len(alerts) == 1 and alerts[0]["rule_id"] == "dns_tunnel" and alerts[0]["severity"] == "medium"

                # ICMP sweep 10 sn penceresi dışına yayılırsa (her 2 sn'de 1 farklı hedef = 11 hedef 22 sn'de) tetiklememeli
                det2 = AnomalyDetector(cooldown_seconds=15.0)
                fired = []
                for idx in range(1, 12):
                    fired.extend(
                        det2.analyze(
                            {
                                "id": idx,
                                "protocol": "ICMP",
                                "icmp_type": 8,
                                "src_ip": "192.0.2.77",
                                "dst_ip": f"198.51.100.{idx}",
                            },
                            timestamp=base + (idx * 2.0),
                        )
                    )
                assert fired == [], f"Pencere dışındaki pingler sweep üretmemeli: {fired}"

            run_test("IDS kural hassasiyeti (normal DNS, ip6.arpa, entropi, capture-time penceresi)", test_ids_precision_rules)

            # ------------------------------------------------------------------
            # 6. Oturum raporu dışa aktarımı (JSON, CSV, Markdown + 400)
            # ------------------------------------------------------------------
            def test_report_exports() -> None:
                # Geçersiz biçim -> 400
                r_bad = client.get("/api/report?format=xml")
                assert r_bad.status_code == 400, r_bad.status_code

                # JSON (AI analizi yokken)
                r_json = client.get("/api/report?format=json")
                assert r_json.status_code == 200
                rep = r_json.json()
                assert rep["source"] == "PCAP: synthetic_test.pcap", rep
                assert rep["total_packets"] == len(sample_packets)
                assert len(rep["protocol_breakdown"]) > 0
                assert len(rep["top_talkers"]) > 0
                assert len(rep["alerts"]) >= 3
                assert rep["latest_ai_analysis"]["answer"] == "Henüz AI analizi yok"

                # CSV
                r_csv = client.get("/api/report?format=csv")
                assert r_csv.status_code == 200
                assert "text/csv" in r_csv.headers.get("content-type", "")
                rows = list(csv.reader(io.StringIO(r_csv.text)))
                assert rows[0] == ["section", "key", "value", "extra"], rows[0]
                sections = {row[0] for row in rows[1:]}
                assert {"meta", "protocol", "top_talker", "alert", "ai_analysis"}.issubset(sections), sections
                assert any("Henüz AI analizi yok" in row for row in rows)

                # Markdown (dikey çizgi kaçışını da doğrula)
                r_md = client.get("/api/report?format=md")
                assert r_md.status_code == 200
                md_text = r_md.text
                assert "# AI Paket Dedektifi" in md_text
                assert "## Protokol Dağılımı" in md_text
                assert "## IDS Güvenlik Uyarıları" in md_text
                assert "Henüz AI analizi yok" in md_text
                assert main_mod._md_cell("a|b\nc") == "a\\|b c"

            run_test("Oturum raporu JSON, CSV, Markdown biçimlerinde üretilir ve geçersiz biçimi reddeder", test_report_exports)

            # ------------------------------------------------------------------
            # 7. IP Tehdit İstihbaratı: özel IP ağ çağrısı yapmaz
            # ------------------------------------------------------------------
            def test_intel_private_no_network() -> None:
                orig_urlopen = urllib.request.urlopen

                def _forbid_network(*args: Any, **kwargs: Any) -> Any:
                    raise AssertionError("Özel/yerel IP için dış ağ çağrısı yapılmamalı!")

                urllib.request.urlopen = _forbid_network  # type: ignore[assignment]
                try:
                    for ip in ("192.168.1.1", "10.0.0.5", "127.0.0.1", "169.254.1.1", "192.0.2.10", "::1"):
                        res = client.get(f"/api/intel/{ip}")
                        assert res.status_code == 200, (ip, res.status_code, res.text)
                        body = res.json()
                        assert body["ok"] is True and body["scope"] == "private", (ip, body)

                    # Geçersiz IP -> 400
                    r_inv = client.get("/api/intel/not-an-ip")
                    assert r_inv.status_code == 400 and r_inv.json()["ok"] is False
                finally:
                    urllib.request.urlopen = orig_urlopen  # type: ignore[assignment]

            run_test("/api/intel özel/yerel/dokümantasyon IP'lerde dış ağ çağrısı yapmaz", test_intel_private_no_network)

            # ------------------------------------------------------------------
            # 8. IP Tehdit İstihbaratı: mock genel IP + önbellek (ağ olmadan)
            # ------------------------------------------------------------------
            def test_intel_public_mocked_and_cached() -> None:
                main_mod.threat_intel.clear_cache()
                orig_urlopen = urllib.request.urlopen
                orig_abuse = os.environ.pop("ABUSEIPDB_API_KEY", None)
                calls = 0

                class _FakeResp:
                    status = 200

                    def __enter__(self) -> "_FakeResp":
                        return self

                    def __exit__(self, *args: Any) -> None:
                        return None

                    def read(self) -> bytes:
                        return json.dumps(
                            {
                                "status": "success",
                                "country": "United States",
                                "countryCode": "US",
                                "regionName": "California",
                                "city": "Mountain View",
                                "isp": "Example ISP",
                                "org": "Example Org",
                                "as": "AS15169 Example",
                                "query": "8.8.8.8",
                            }
                        ).encode("utf-8")

                def _fake_urlopen(req: Any, timeout: float = 5.0) -> _FakeResp:
                    nonlocal calls
                    calls += 1
                    return _FakeResp()

                urllib.request.urlopen = _fake_urlopen  # type: ignore[assignment]
                try:
                    r1 = client.get("/api/intel/8.8.8.8")
                    assert r1.status_code == 200
                    d1 = r1.json()
                    assert d1["ok"] is True and d1["scope"] == "public" and d1["countryCode"] == "US"
                    assert d1["reputation"] is None and d1["cached"] is False
                    assert calls == 1

                    # İkinci çağrı önbellekten dönmeli (urlopen tekrar çağrılmaz)
                    r2 = client.get("/api/intel/8.8.8.8")
                    assert r2.status_code == 200
                    d2 = r2.json()
                    assert d2["cached"] is True and calls == 1
                finally:
                    urllib.request.urlopen = orig_urlopen  # type: ignore[assignment]
                    if orig_abuse is not None:
                        os.environ["ABUSEIPDB_API_KEY"] = orig_abuse

            run_test("/api/intel genel IP mock yanıtı ve 1 saatlik önbellek çalışır", test_intel_public_mocked_and_cached)

            # ------------------------------------------------------------------
            # 9. Ollama erişilemez -> OLLAMA_UNAVAILABLE + mock Ollama başarısı rapora yazılır
            # ------------------------------------------------------------------
            def test_ollama_provider() -> None:
                orig_url = os.environ.get("OLLAMA_URL")
                orig_model = os.environ.get("OLLAMA_MODEL")
                os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"
                os.environ["OLLAMA_MODEL"] = "llama3.2"
                try:
                    res = client.post(
                        "/api/ai/chat",
                        json={"question": "Trafiği özetle", "mode": "soc", "provider": "ollama"},
                    )
                    assert res.status_code == 200, res.text
                    body = res.json()
                    assert body["ok"] is False, body
                    assert body["code"] == "OLLAMA_UNAVAILABLE", body
                    assert body["provider"] == "ollama", body
                    assert "ollama serve" in body["error"] and "ollama pull" in body["error"], body

                    # /api/ai/providers uç noktası model adını döner
                    prov = client.get("/api/ai/providers")
                    assert prov.status_code == 200
                    pdata = prov.json()
                    assert pdata["ok"] is True and pdata["ollama"]["model"] == "llama3.2"
                    assert pdata["ollama"]["available"] is False

                    # Mock başarılı Ollama yanıtı -> raporda latest_ai_analysis güncellenir
                    orig_urlopen = urllib.request.urlopen

                    class _FakeOllamaResp:
                        status = 200

                        def __enter__(self) -> "_FakeOllamaResp":
                            return self

                        def __exit__(self, *args: Any) -> None:
                            return None

                        def read(self) -> bytes:
                            return json.dumps(
                                {
                                    "model": "llama3.2",
                                    "message": {"role": "assistant", "content": "- **Anomali:** ICMP flood ve DNS tünelleme görüldü."},
                                }
                            ).encode("utf-8")

                    urllib.request.urlopen = lambda req, timeout=120: _FakeOllamaResp()  # type: ignore[assignment]
                    try:
                        ok_res = client.post(
                            "/api/ai/chat",
                            json={"question": "Özetle", "mode": "soc", "provider": "ollama"},
                        )
                        assert ok_res.status_code == 200
                        ok_body = ok_res.json()
                        assert ok_body["ok"] is True and ok_body["provider"] == "ollama" and ok_body["model"] == "llama3.2"

                        rep_after = client.get("/api/report?format=json").json()
                        ai_blk = rep_after["latest_ai_analysis"]
                        assert ai_blk["provider"] == "ollama" and ai_blk["model"] == "llama3.2"
                        assert "ICMP flood" in ai_blk["answer"]
                    finally:
                        urllib.request.urlopen = orig_urlopen  # type: ignore[assignment]
                finally:
                    if orig_url is None:
                        os.environ.pop("OLLAMA_URL", None)
                    else:
                        os.environ["OLLAMA_URL"] = orig_url
                    if orig_model is None:
                        os.environ.pop("OLLAMA_MODEL", None)
                    else:
                        os.environ["OLLAMA_MODEL"] = orig_model

            run_test("Ollama erişilemez -> OLLAMA_UNAVAILABLE; başarılı yanıt rapora işlenir", test_ollama_provider)

            # ------------------------------------------------------------------
            # 10. LocalOnlyMiddleware yabancı Origin başlığını tüm yeni uç noktalarda engeller
            # ------------------------------------------------------------------
            def test_middleware_blocks_evil_origin() -> None:
                evil_headers = {"Origin": "https://evil.example"}
                checks = [
                    ("GET", "/api/interfaces"),
                    ("GET", "/api/ai/providers"),
                    ("GET", "/api/pcap/export"),
                    ("POST", "/api/pcap/upload?filename=x.pcap"),
                    ("GET", "/api/intel/192.168.1.1"),
                    ("GET", "/api/report?format=json"),
                ]
                for method, path in checks:
                    res = client.request(method, path, headers=evil_headers)
                    assert res.status_code == 403, (method, path, res.status_code)
                    assert res.json().get("ok") is False

            run_test("LocalOnlyMiddleware Origin: https://evil.example isteklerini tüm uç noktalarda engeller", test_middleware_blocks_evil_origin)

            # Temiz durum bırak
            client.post("/api/sniffer/clear")

    print(f"\nToplam {passed}/{passed} test başarıyla geçti.")


def test_phase1_toolkit_end_to_end() -> None:
    """Pytest üzerinden tüm Faz 1 araç takımı senaryolarını çalıştırır."""
    main()


if __name__ == "__main__":
    main()
