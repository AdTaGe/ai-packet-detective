"""
Harici özel IDS kuralları (`backend/rule_loader.py`, `rules.yaml`) ve
`/api/rules` + `/api/rules/reload` uç nokta testleri — tamamen çevrimdışı.
"""

from __future__ import annotations

from pathlib import Path

from scapy.all import IP, TCP, Ether  # type: ignore[import-untyped]

from backend import main as main_mod
from backend.rule_loader import DEFAULT_RULES_PATH, RuleEngine, load_rules
from tests.conftest import DST_MAC, SRC_MAC


def test_shipped_rules_yaml_loads_cleanly_with_five_risky_ports():
    rules, ja3_list, errors = load_rules(DEFAULT_RULES_PATH)
    assert errors == []
    assert ja3_list == set()

    enabled_ids = {r.id for r in rules if r.enabled}
    assert {
        "RISKY-PORT-21",
        "RISKY-PORT-23",
        "RISKY-PORT-1337",
        "RISKY-PORT-4444",
        "RISKY-PORT-6667",
    }.issubset(enabled_ids)

    by_id = {r.id: r for r in rules}
    for port_num in (21, 23, 1337, 4444, 6667):
        rule = by_id[f"RISKY-PORT-{port_num}"]
        assert rule.severity == "medium"
        assert port_num in rule.ports


def test_missing_file_returns_zero_rules_and_one_error_without_raising(tmp_path: Path):
    rules, ja3_list, errors = load_rules(tmp_path / "does_not_exist.yaml")
    assert rules == []
    assert ja3_list == set()
    assert len(errors) == 1


def test_validation_errors_reported_and_skipped_without_raising(tmp_path: Path):
    bad_yaml = tmp_path / "bad_rules.yaml"
    bad_yaml.write_text(
        """
unknown_top_key: 123
rules:
  - id: VALID-ONE
    name: "Geçerli Kural"
    severity: medium
    protocol: tcp
    port: 2323
  - id: VALID-ONE
    name: "Yinelenen ID"
    severity: medium
    port: 2324
  - id: UNKNOWN-KEY
    name: "Bilinmeyen Alan"
    severity: high
    port: 80
    extra_bad_field: true
  - id: BAD-SEV
    name: "Geçersiz Önem"
    severity: CRITICAL
    port: 80
  - id: BAD-PROTO
    name: "Geçersiz Protokol"
    severity: low
    protocol: ftp
    port: 21
  - id: BAD-PORT
    name: "Geçersiz Port"
    severity: low
    port: 70000
  - id: BAD-IP
    name: "Geçersiz IP"
    severity: low
    ip: "999.999.999.999/24"
  - id: BAD-REGEX
    name: "Geçersiz Regex"
    severity: high
    payload_regex: "[unclosed"
  - id: NO-CONDITION
    name: "Koşulsuz Kural"
    severity: low
    protocol: tcp
ja3_blocklist:
  - "not-a-valid-hash"
  - "0123456789abcdef0123456789abcdef"
""",
        encoding="utf-8",
    )

    rules, ja3_list, errors = load_rules(bad_yaml)
    # Yalnızca VALID-ONE geçerli olmalı, diğer tüm hatalı kurallar atlanıp raporlanmalı
    assert [r.id for r in rules] == ["VALID-ONE"]
    assert ja3_list == {"0123456789abcdef0123456789abcdef"}
    # 1 top-level + 8 kural hatası + 1 ja3 hatası = 10 hata
    assert len(errors) == 10


def test_rule_matching_port_list_cidr_payload_disabled_cooldown_and_placeholders(
    tmp_path: Path, make_packet
):
    rules_file = tmp_path / "custom.yaml"
    rules_file.write_text(
        """
rules:
  - id: CUSTOM-MULTI
    name: "Özel Çoklu Koşul"
    severity: high
    enabled: true
    protocol: http
    port: [80, 8080]
    ip: 192.0.2.0/24
    payload_contains: "USER "
    payload_regex: "(?i)pass(word)?=[a-z0-9]+"
    description: "{src_ip}:{src_port} -> {dst_ip}:{dst_port} ({protocol}) {untouched}"
    cooldown_seconds: 30
  - id: DISABLED-RULE
    name: "Devre Dışı"
    severity: critical
    enabled: false
    protocol: any
    port: 80
ja3_blocklist: []
""",
        encoding="utf-8",
    )

    engine = RuleEngine(rules_path=rules_file)
    base = 1_700_000_000.0

    pkt = make_packet(
        protocol="HTTP",
        src_ip="192.0.2.15",
        dst_ip="198.51.100.80",
        src_port=55000,
        dst_port=8080,
    )
    payload = b"user admin&password=abc123"

    # Eşleşir + yalnızca 5 izinli yer tutucu değiştirilir ({untouched} korunur)
    alerts = engine.evaluate(pkt, payload_bytes=payload, now=base)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "CUSTOM-MULTI"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["description"] == "192.0.2.15:55000 -> 198.51.100.80:8080 (HTTP) {untouched}"

    # Cooldown (30 sn) içinde tekrar ateşlememeli
    assert engine.evaluate(pkt, payload_bytes=payload, now=base + 10.0) == []
    # Cooldown sonrası tekrar ateşlemeli
    alerts_after = engine.evaluate(pkt, payload_bytes=payload, now=base + 31.0)
    assert len(alerts_after) == 1

    # 4096 bayt sınırından sonraki yük eşleşmemeli
    late_payload = (b"X" * 4100) + payload
    assert engine.evaluate(pkt, payload_bytes=late_payload, now=base + 100.0) == []

    # IP/CIDR uymazsa eşleşmemeli
    pkt_other_ip = make_packet(
        protocol="HTTP",
        src_ip="203.0.113.15",
        dst_ip="198.51.100.80",
        src_port=55000,
        dst_port=8080,
    )
    assert engine.evaluate(pkt_other_ip, payload_bytes=payload, now=base + 100.0) == []


def test_risky_port_4444_fires_through_rule_engine():
    raw_pkt = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="198.51.100.44")
        / TCP(sport=50000, dport=4444, flags="S")
    )
    res = main_mod.sniffer._record_packet(raw_pkt, capture_time=1_700_000_000.0)
    assert res is not None
    parsed, alerts = res
    assert parsed["has_alert"] is True
    assert any(a["rule_id"] == "RISKY-PORT-4444" and a["severity"] == "medium" for a in alerts)


def test_rules_endpoints_and_hot_reload_with_env(client, tmp_path: Path, monkeypatch):
    tmp_rules = tmp_path / "my_custom_rules.yaml"
    tmp_rules.write_text(
        """
rules:
  - id: TEMP-RULE-1
    name: "Geçici Test Kuralı"
    severity: low
    enabled: true
    protocol: tcp
    dst_port: 9999
ja3_blocklist: []
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("RULES_FILE", str(tmp_rules))

    # Reload uç noktası yeni dosyayı yüklemeli ve yalnızca dosya adını dönmeli (tam yol değil!)
    r_reload = client.post("/api/rules/reload")
    assert r_reload.status_code == 200
    data = r_reload.json()
    assert data["ok"] is True
    assert data["path"] == "my_custom_rules.yaml"
    assert "/" not in data["path"] and "\\" not in data["path"]
    assert data["errors"] == []
    assert data["ja3_blocklist_count"] == 0
    assert len(data["rules"]) == 1
    assert data["rules"][0]["id"] == "TEMP-RULE-1"

    r_get = client.get("/api/rules")
    assert r_get.status_code == 200
    assert r_get.json()["rules"][0]["id"] == "TEMP-RULE-1"

    # Yabancı Origin engellenmeli
    assert client.get("/api/rules", headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/rules/reload", headers={"Origin": "https://evil.example"}).status_code == 403
