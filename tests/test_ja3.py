"""
TLS JA3 parmak izi (`backend/ja3.py`), GREASE ayıklama, nadir/yaygın sınıflandırma
ve `ja3_blocklist` IDS uyarısı testleri — tamamen çevrimdışı ve sentetik.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw  # type: ignore[import-untyped]

from backend.filters import matches, parse_query
from backend.ja3 import is_grease, ja3_hash, ja3_string, parse_client_hello
from backend.sniffer import PacketSniffer
from tests.conftest import DST_MAC, SRC_MAC


def _build_client_hello(
    *,
    version: int = 0x0303,
    ciphers: list[int] | None = None,
    extensions: list[tuple[int, bytes]] | None = None,
) -> bytes:
    """Bilinen alanlarla RFC uyumlu ham TLS ClientHello kaydı oluşturur."""
    cipher_list = ciphers if ciphers is not None else [0x0A0A, 0x1301, 0x1302, 0xC02F]
    ext_list = extensions if extensions is not None else []

    ext_bytes = bytearray()
    for ext_type, ext_data in ext_list:
        ext_bytes.extend(ext_type.to_bytes(2, "big"))
        ext_bytes.extend(len(ext_data).to_bytes(2, "big"))
        ext_bytes.extend(ext_data)

    body = bytearray()
    body.extend(version.to_bytes(2, "big"))
    body.extend(b"\x11" * 32)  # random
    body.append(0)  # session_id_len = 0
    body.extend((len(cipher_list) * 2).to_bytes(2, "big"))
    for c in cipher_list:
        body.extend(c.to_bytes(2, "big"))
    body.extend(b"\x01\x00")  # compression_methods: null
    if ext_bytes:
        body.extend(len(ext_bytes).to_bytes(2, "big"))
        body.extend(ext_bytes)

    handshake = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def _sni_ext(host: str) -> tuple[int, bytes]:
    raw = host.encode("ascii")
    entry = b"\x00" + len(raw).to_bytes(2, "big") + raw
    return 0x0000, len(entry).to_bytes(2, "big") + entry


def _groups_ext(groups: list[int]) -> tuple[int, bytes]:
    data = b"".join(g.to_bytes(2, "big") for g in groups)
    return 0x000A, len(data).to_bytes(2, "big") + data


def _ec_formats_ext(formats: list[int]) -> tuple[int, bytes]:
    return 0x000B, bytes([len(formats), *formats])


def test_ja3_reference_string_and_md5_excluding_grease():
    assert is_grease(0x0A0A) is True
    assert is_grease(0xFAFA) is True
    assert is_grease(0x1A2A) is False
    assert is_grease(0x1301) is False

    # Elle bilinen alanlar + GREASE değerleri (0x0a0a, 0x2a2a, 0x6a6a)
    # Version: 0x0303 = 771
    # Ciphers (GREASE hariç): 0x1301 (4865), 0x1302 (4866), 0xc02f (49199)
    # Extensions (GREASE hariç): 0 (SNI), 10 (groups), 11 (ec_formats), 43 (supported_versions)
    # Groups (GREASE hariç): 29 (x25519), 23 (secp256r1), 24 (secp384r1)
    # EC point formats: 0 (uncompressed)
    hello_bytes = _build_client_hello(
        version=0x0303,
        ciphers=[0x0A0A, 0x1301, 0x1302, 0xC02F],
        extensions=[
            (0x2A2A, b""),
            _sni_ext("example.com"),
            _groups_ext([0x6A6A, 29, 23, 24]),
            _ec_formats_ext([0]),
            (43, b"\x02\x03\x04"),
        ],
    )

    parsed = parse_client_hello(hello_bytes)
    assert parsed is not None
    assert parsed["version"] == 771
    assert parsed["sni"] == "example.com"

    expected_str = "771,4865-4866-49199,0-10-11-43,29-23-24,0"
    expected_md5 = hashlib.md5(expected_str.encode("ascii")).hexdigest()

    assert ja3_string(parsed) == expected_str
    assert ja3_hash(parsed) == expected_md5
    assert ja3_hash(expected_str) == expected_md5


def test_parse_client_hello_truncated_returns_none():
    hello_bytes = _build_client_hello(
        extensions=[_sni_ext("example.org"), _groups_ext([29, 23]), _ec_formats_ext([0])]
    )
    assert parse_client_hello(hello_bytes) is not None

    # Her kesik önek None dönmeli ve asla istisna fırlatmamalı
    for cut in range(len(hello_bytes)):
        assert parse_client_hello(hello_bytes[:cut]) is None

    assert parse_client_hello(b"GET / HTTP/1.1\r\n\r\n") is None
    assert parse_client_hello(b"") is None


def test_sniffer_ja3_fields_blocklist_alert_and_classification(tmp_path: Path):
    hello_bytes = _build_client_hello(
        ciphers=[0x1301, 0xC02F],
        extensions=[_sni_ext("example.com"), _groups_ext([29, 23]), _ec_formats_ext([0])],
    )
    expected_hash = ja3_hash(parse_client_hello(hello_bytes))  # type: ignore[arg-type]

    # 1) Engelli liste olmadan: nadir -> yaygın sınıflandırması ve serbest metin araması
    rules_clean = tmp_path / "clean_rules.yaml"
    rules_clean.write_text("rules: []\nja3_blocklist: []\n", encoding="utf-8")
    sniffer = PacketSniffer(
        max_packets=50,
        max_alerts=20,
        extracted_dir=tmp_path / "extracted",
        rules_path=rules_clean,
    )

    def _make_hello_pkt(src_ip: str, sport: int):
        return (
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(src=src_ip, dst="203.0.113.44")
            / TCP(sport=sport, dport=443, flags="PA")
            / Raw(hello_bytes)
        )

    res1 = sniffer._record_packet(_make_hello_pkt("192.0.2.10", 51001), capture_time=1_700_000_001.0)
    assert res1 is not None
    pkt1, alerts1 = res1
    assert pkt1["ja3"] == expected_hash
    assert pkt1["ja3_string"] == "771,4865-49199,0-10-11,29-23,0"
    assert alerts1 == []
    assert sniffer.classify_ja3(expected_hash) == "rare"
    assert matches(pkt1, parse_query(expected_hash[:12])) is True

    # Aynı istemciden 2. kez -> hâlâ "rare" (1 IP, <= 2 kez)
    sniffer._record_packet(_make_hello_pkt("192.0.2.10", 51002), capture_time=1_700_000_002.0)
    assert sniffer.classify_ja3(expected_hash) == "rare"

    # 3. kez -> "common"
    sniffer._record_packet(_make_hello_pkt("192.0.2.10", 51003), capture_time=1_700_000_003.0)
    assert sniffer.classify_ja3(expected_hash) == "common"

    # 2) Engelli listeye ekle -> "blocklisted" sınıflandırması + "ja3_blocklist" uyarısı + cooldown
    rules_blocked = tmp_path / "blocked_rules.yaml"
    rules_blocked.write_text(
        f'rules: []\nja3_blocklist:\n  - "{expected_hash}"\n',
        encoding="utf-8",
    )
    sniffer.reload_rules(rules_blocked)
    assert sniffer.classify_ja3(expected_hash) == "blocklisted"

    res_blk = sniffer._record_packet(_make_hello_pkt("192.0.2.20", 52001), capture_time=1_700_000_010.0)
    assert res_blk is not None
    _, alerts_blk = res_blk
    assert len(alerts_blk) == 1
    assert alerts_blk[0]["rule_id"] == "ja3_blocklist"
    assert alerts_blk[0]["severity"] == "high"

    # Cooldown içinde aynı (hash, src_ip) ikinci uyarı üretmemeli
    res_cd = sniffer._record_packet(_make_hello_pkt("192.0.2.20", 52002), capture_time=1_700_000_015.0)
    assert res_cd is not None
    assert res_cd[1] == []

    # Farklı kaynak IP kendi cooldown'ıyla uyarı üretmeli
    res_other = sniffer._record_packet(_make_hello_pkt("192.0.2.21", 52003), capture_time=1_700_000_016.0)
    assert res_other is not None
    assert len(res_other[1]) == 1
    assert res_other[1][0]["rule_id"] == "ja3_blocklist"


def test_inspect_endpoint_includes_ja3_info(client):
    from backend import main as main_mod

    hello_bytes = _build_client_hello(
        ciphers=[0x1301, 0xC02F],
        extensions=[_sni_ext("example.com"), _groups_ext([29, 23]), _ec_formats_ext([0])],
    )
    pkt = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src="192.0.2.10", dst="203.0.113.44")
        / TCP(sport=51200, dport=443, flags="PA")
        / Raw(hello_bytes)
    )
    rec = main_mod.sniffer._record_packet(pkt, capture_time=1_700_000_001.0)
    assert rec is not None
    pkt_id = rec[0]["id"]

    res = client.get(f"/api/packets/{pkt_id}/inspect")
    assert res.status_code == 200
    data = res.json()
    assert data["ok"] is True
    assert data["ja3"]["hash"] == rec[0]["ja3"]
    assert data["ja3"]["string"] == rec[0]["ja3_string"]
    assert data["ja3"]["status"] == "rare"
    tls_layer = next(layer for layer in data["layers"] if layer["name"] == "TLS")
    tls_fields = dict(tls_layer["fields"])
    assert tls_fields["ja3"] == rec[0]["ja3"]
    assert tls_fields["ja3_string"] == rec[0]["ja3_string"]
