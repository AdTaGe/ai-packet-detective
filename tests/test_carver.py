"""
HTTP/1.x Dosya Çıkarıcı (`backend/carver.py`) ve `/api/files` uç nokta testleri.

Tamamen çevrimdışıdır; yalnızca RFC 5737 IP'leri, example.com alan adları,
02:00:... MAC adresleri ve `tmp_path` kullanılır.
"""

from __future__ import annotations

import gzip
import hashlib
from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcap  # type: ignore[import-untyped]

from backend.carver import HttpCarver
from tests.conftest import DST_MAC, SRC_MAC, set_pkt_time

CLIENT_IP = "192.0.2.10"
SERVER_IP = "198.51.100.20"

# Geçerli PNG sihirli bayt başlığı içeren küçük sentetik dosya
PNG_BODY = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"
    b"\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc`\x00\x00\x00\x02\x00\x01H\xaf\xa4q"
    b"\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _tcp_pkt(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    *,
    seq: int,
    flags: str = "PA",
    payload: bytes = b"",
    ts: float = 1_700_000_000.0,
):
    pkt = (
        Ether(src=SRC_MAC, dst=DST_MAC)
        / IP(src=src_ip, dst=dst_ip)
        / TCP(sport=src_port, dport=dst_port, seq=seq, flags=flags)
    )
    if payload:
        pkt = pkt / Raw(payload)
    return set_pkt_time(pkt, ts)


def test_carver_out_of_order_and_duplicate_png(tmp_path: Path):
    carver = HttpCarver(output_dir=tmp_path / "extracted")
    base_ts = 1_700_000_000.0

    req_bytes = b"GET /assets/logo.png?v=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"
    resp_headers = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/octet-stream\r\n"
        + f"Content-Length: {len(PNG_BODY)}\r\n\r\n".encode("ascii")
    )
    resp_stream = resp_headers + PNG_BODY

    # Yanıtı 3 TCP segmentine böl (başlık + gövde 3 parçada)
    split1 = len(resp_headers) + 12
    split2 = len(resp_headers) + 38
    seg1 = resp_stream[:split1]
    seg2 = resp_stream[split1:split2]
    seg3 = resp_stream[split2:]

    seq0 = 5000
    p_req = _tcp_pkt(CLIENT_IP, 50000, SERVER_IP, 80, seq=100, payload=req_bytes, ts=base_ts)
    p_seg1 = _tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50000, seq=seq0, payload=seg1, ts=base_ts + 0.1)
    p_seg2 = _tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50000, seq=seq0 + len(seg1), payload=seg2, ts=base_ts + 0.2)
    p_seg3 = _tcp_pkt(
        SERVER_IP, 80, CLIENT_IP, 50000, seq=seq0 + len(seg1) + len(seg2), payload=seg3, ts=base_ts + 0.3
    )
    p_seg2_dup = _tcp_pkt(
        SERVER_IP, 80, CLIENT_IP, 50000, seq=seq0 + len(seg1), payload=seg2, ts=base_ts + 0.25
    )

    # Sırasız teslimat + yineleme: istek -> seg3 -> seg1 -> seg2_dup -> seg2
    carved = []
    for pkt in (p_req, p_seg3, p_seg1, p_seg2_dup, p_seg2):
        carved.extend(carver.feed(pkt, float(pkt.time)))

    assert len(carved) == 1
    meta = carved[0]
    assert meta["size"] == len(PNG_BODY)
    assert meta["sha256"] == hashlib.sha256(PNG_BODY).hexdigest()
    assert meta["mime"] == "image/png"
    assert meta["filename"] == "logo.png"
    assert meta["src_ip"] == SERVER_IP
    assert meta["src_port"] == 80
    assert meta["dst_ip"] == CLIENT_IP
    assert meta["dst_port"] == 50000
    assert meta["host"] == "example.com"
    assert meta["http_status"] == 200
    assert meta["truncated"] is False

    stored = (tmp_path / "extracted") / f"{meta['id']}.bin"
    assert stored.is_file()
    assert stored.read_bytes() == PNG_BODY


def test_carver_chunked_encoding(tmp_path: Path):
    carver = HttpCarver(output_dir=tmp_path / "extracted")
    base_ts = 1_700_000_100.0
    body = b"Hello chunked world! 0123456789"
    c1 = body[:10]
    c2 = body[10:]
    chunked_wire = (
        f"{len(c1):x}\r\n".encode("ascii")
        + c1
        + b"\r\n"
        + f"{len(c2):x};ext=1\r\n".encode("ascii")
        + c2
        + b"\r\n0\r\n\r\n"
    )
    req = _tcp_pkt(
        CLIENT_IP, 50001, SERVER_IP, 80, seq=1,
        payload=b"GET /notes.txt HTTP/1.1\r\nHost: example.com\r\n\r\n", ts=base_ts,
    )
    resp = _tcp_pkt(
        SERVER_IP, 80, CLIENT_IP, 50001, seq=10,
        payload=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n" + chunked_wire,
        ts=base_ts + 0.1,
    )

    assert carver.feed(req, base_ts) == []
    carved = carver.feed(resp, base_ts + 0.1)
    assert len(carved) == 1
    assert carved[0]["size"] == len(body)
    assert carved[0]["sha256"] == hashlib.sha256(body).hexdigest()
    assert carved[0]["filename"] == "notes.txt"
    assert carved[0]["mime"] == "text/plain"


def test_carver_gzip_content_encoding_and_zip_bomb_cap(tmp_path: Path):
    carver = HttpCarver(output_dir=tmp_path / "extracted", max_file_bytes=4096)
    base_ts = 1_700_000_200.0
    plain = b"%PDF-1.7\nSynthetic PDF payload for gzip test.\n" * 10
    compressed = gzip.compress(plain)

    req = _tcp_pkt(
        CLIENT_IP, 50002, SERVER_IP, 80, seq=1,
        payload=b"GET /report.pdf HTTP/1.1\r\nHost: example.org\r\n\r\n", ts=base_ts,
    )
    resp = _tcp_pkt(
        SERVER_IP, 80, CLIENT_IP, 50002, seq=10,
        payload=(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
            + f"Content-Length: {len(compressed)}\r\n\r\n".encode("ascii")
            + compressed
        ),
        ts=base_ts + 0.1,
    )
    carver.feed(req, base_ts)
    carved = carver.feed(resp, base_ts + 0.1)
    assert len(carved) == 1
    assert carved[0]["size"] == len(plain)
    assert carved[0]["sha256"] == hashlib.sha256(plain).hexdigest()
    assert carved[0]["mime"] == "application/pdf"
    assert carved[0]["truncated"] is False

    # Sıkıştırılmış gövde açıldığında per-file cap'i (4096 B) aşarsa kesilmeli (zip-bomb koruması)
    bomb_plain = b"A" * 50_000
    bomb_gz = gzip.compress(bomb_plain)
    req2 = _tcp_pkt(
        CLIENT_IP, 50003, SERVER_IP, 80, seq=1,
        payload=b"GET /bomb.txt HTTP/1.1\r\nHost: example.org\r\n\r\n", ts=base_ts + 1.0,
    )
    resp2 = _tcp_pkt(
        SERVER_IP, 80, CLIENT_IP, 50003, seq=10,
        payload=(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
            + f"Content-Length: {len(bomb_gz)}\r\n\r\n".encode("ascii")
            + bomb_gz
        ),
        ts=base_ts + 1.1,
    )
    carver.feed(req2, base_ts + 1.0)
    carved_bomb = carver.feed(resp2, base_ts + 1.1)
    assert len(carved_bomb) == 1
    assert carved_bomb[0]["size"] == 4096
    assert carved_bomb[0]["truncated"] is True


def test_carver_keep_alive_two_responses(tmp_path: Path):
    carver = HttpCarver(output_dir=tmp_path / "extracted")
    base_ts = 1_700_000_300.0
    b1 = b"first-response-body"
    b2 = b"second-response-body-longer"

    req1 = b"GET /one.txt HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n"
    req2 = b"GET /two.txt HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
    resp1 = f"HTTP/1.1 200 OK\r\nContent-Length: {len(b1)}\r\n\r\n".encode("ascii") + b1
    resp2 = f"HTTP/1.1 200 OK\r\nContent-Length: {len(b2)}\r\n\r\n".encode("ascii") + b2

    pkts = [
        _tcp_pkt(CLIENT_IP, 50010, SERVER_IP, 80, seq=100, payload=req1, ts=base_ts),
        _tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50010, seq=200, payload=resp1, ts=base_ts + 0.1),
        _tcp_pkt(CLIENT_IP, 50010, SERVER_IP, 80, seq=100 + len(req1), payload=req2, ts=base_ts + 0.2),
        _tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50010, seq=200 + len(resp1), payload=resp2, ts=base_ts + 0.3),
    ]
    carved = []
    for p in pkts:
        carved.extend(carver.feed(p, float(p.time)))

    assert len(carved) == 2
    assert carved[0]["filename"] == "one.txt"
    assert carved[0]["sha256"] == hashlib.sha256(b1).hexdigest()
    assert carved[1]["filename"] == "two.txt"
    assert carved[1]["sha256"] == hashlib.sha256(b2).hexdigest()


def test_carver_content_disposition_sanitization_and_storage_name(tmp_path: Path):
    out_dir = tmp_path / "extracted"
    carver = HttpCarver(output_dir=out_dir)
    base_ts = 1_700_000_400.0
    body = b"MZ\x90\x00synthetic-pe-header"

    req = _tcp_pkt(
        CLIENT_IP, 50020, SERVER_IP, 80, seq=1,
        payload=b"GET /download HTTP/1.1\r\nHost: example.com\r\n\r\n", ts=base_ts,
    )
    resp = _tcp_pkt(
        SERVER_IP, 80, CLIENT_IP, 50020, seq=10,
        payload=(
            b'HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename="../../evil.sh"\r\n'
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        ),
        ts=base_ts + 0.1,
    )
    carver.feed(req, base_ts)
    carved = carver.feed(resp, base_ts + 0.1)
    assert len(carved) == 1
    meta = carved[0]
    assert meta["filename"] == "evil.sh"
    assert ".." not in meta["filename"] and "/" not in meta["filename"] and "\\" not in meta["filename"]
    assert meta["mime"] == "application/vnd.microsoft.portable-executable"

    # Diskteki dosya yalnızca <id>.bin olarak tmp dizininde saklanmalı
    files_on_disk = list(out_dir.iterdir())
    assert files_on_disk == [out_dir / f"{meta['id']}.bin"]
    assert not (tmp_path / "evil.sh").exists()


def test_carver_per_file_cap_truncates_and_304_head_produce_nothing(tmp_path: Path):
    carver = HttpCarver(output_dir=tmp_path / "extracted", max_file_bytes=64)
    base_ts = 1_700_000_500.0

    # 304 ve HEAD yanıtları hiç dosya üretmemeli
    req_head = b"HEAD /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
    resp_head = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
    req_304 = b"GET /cached.css HTTP/1.1\r\nHost: example.com\r\n\r\n"
    resp_304 = b"HTTP/1.1 304 Not Modified\r\n\r\n"

    for pkt in (
        _tcp_pkt(CLIENT_IP, 50030, SERVER_IP, 80, seq=1, payload=req_head, ts=base_ts),
        _tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50030, seq=10, payload=resp_head, ts=base_ts + 0.1),
        _tcp_pkt(CLIENT_IP, 50030, SERVER_IP, 80, seq=1 + len(req_head), payload=req_304, ts=base_ts + 0.2),
        _tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50030, seq=10 + len(resp_head), payload=resp_304, ts=base_ts + 0.3),
    ):
        assert carver.feed(pkt, float(pkt.time)) == []

    # Per-file cap (64 B) aşımı -> truncated=True
    big_body = b"X" * 200
    carver.feed(
        _tcp_pkt(CLIENT_IP, 50031, SERVER_IP, 80, seq=1, payload=b"GET /big.bin HTTP/1.1\r\n\r\n", ts=base_ts + 1.0),
        base_ts + 1.0,
    )
    carved = carver.feed(
        _tcp_pkt(
            SERVER_IP, 80, CLIENT_IP, 50031, seq=10,
            payload=f"HTTP/1.1 200 OK\r\nContent-Length: {len(big_body)}\r\n\r\n".encode("ascii") + big_body,
            ts=base_ts + 1.1,
        ),
        base_ts + 1.1,
    )
    assert len(carved) == 1
    assert carved[0]["size"] == 64
    assert carved[0]["truncated"] is True


def test_files_endpoints_via_pcap_upload(client, tmp_path: Path):
    base_ts = 1_700_000_600.0
    req_bytes = b"GET /sample/icon.png HTTP/1.1\r\nHost: example.com\r\n\r\n"
    resp_bytes = (
        b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n"
        + f"Content-Length: {len(PNG_BODY)}\r\n\r\n".encode("ascii")
        + PNG_BODY
    )
    pkts = [
        _tcp_pkt(CLIENT_IP, 50050, SERVER_IP, 80, seq=1000, flags="S", ts=base_ts),
        _tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50050, seq=2000, flags="SA", ts=base_ts + 0.01),
        _tcp_pkt(CLIENT_IP, 50050, SERVER_IP, 80, seq=1001, flags="PA", payload=req_bytes, ts=base_ts + 0.02),
        _tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50050, seq=2001, flags="PA", payload=resp_bytes, ts=base_ts + 0.05),
    ]
    pcap_path = tmp_path / "http_carve.pcap"
    wrpcap(str(pcap_path), pkts)

    up = client.post(
        "/api/pcap/upload?filename=http_carve.pcap",
        content=pcap_path.read_bytes(),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert up.status_code == 200 and up.json()["ok"] is True

    listing = client.get("/api/files")
    assert listing.status_code == 200
    ldata = listing.json()
    assert ldata["ok"] is True
    assert ldata["skipped"] == 0
    assert ldata["total_bytes"] == len(PNG_BODY)
    assert len(ldata["files"]) == 1

    fmeta = ldata["files"][0]
    assert fmeta["filename"] == "icon.png"
    assert fmeta["mime"] == "image/png"
    assert fmeta["sha256"] == hashlib.sha256(PNG_BODY).hexdigest()

    # İndirme başlıkları ve içerik baytları doğrulaması
    dl = client.get(f"/api/files/{fmeta['id']}/download")
    assert dl.status_code == 200
    assert dl.headers.get("content-type", "").startswith("application/octet-stream")
    assert 'attachment; filename="icon.png"' in dl.headers.get("content-disposition", "")
    assert dl.headers.get("x-content-type-options") == "nosniff"
    assert dl.headers.get("content-security-policy") == "sandbox"
    assert dl.content == PNG_BODY

    # Geçersiz / mevcut olmayan kimlikler -> 404
    assert client.get("/api/files/not-valid-hex/download").status_code == 404
    assert client.get("/api/files/0000000000000000/download").status_code == 404

    # Yabancı Origin engellenmeli
    assert client.get("/api/files", headers={"Origin": "https://evil.example"}).status_code == 403

    # clear() oturumun *.bin dosyalarını temizlemeli
    assert client.post("/api/sniffer/clear").status_code == 200
    assert client.get("/api/files").json()["files"] == []
    assert client.get(f"/api/files/{fmeta['id']}/download").status_code == 404


def test_carver_eof_delimited_body_flushes_on_fin(tmp_path: Path):
    carver = HttpCarver(output_dir=tmp_path / "extracted")
    base_ts = 1_700_000_700.0
    body = b"eof-delimited-plain-text-file"
    carver.feed(
        _tcp_pkt(CLIENT_IP, 50060, SERVER_IP, 80, seq=1, payload=b"GET /eof.txt HTTP/1.0\r\n\r\n", ts=base_ts),
        base_ts,
    )
    # Content-Length ve Transfer-Encoding yok; FIN gelene kadar bekle
    assert (
        carver.feed(
            _tcp_pkt(
                SERVER_IP, 80, CLIENT_IP, 50060, seq=10, flags="PA",
                payload=b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body,
                ts=base_ts + 0.1,
            ),
            base_ts + 0.1,
        )
        == []
    )
    carved = carver.feed(
        _tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50060, seq=10 + 43 + len(body), flags="FA", ts=base_ts + 0.2),
        base_ts + 0.2,
    )
    assert len(carved) == 1
    assert carved[0]["size"] == len(body)
    assert carved[0]["sha256"] == hashlib.sha256(body).hexdigest()
    assert carved[0]["filename"] == "eof.txt"


def test_carver_midstream_non_http_is_capped_and_stays_dropped(tmp_path: Path):
    # Başı görülmemiş (SYN yok) HTTP olmayan büyük akış 20 MB değil ~64 KB'ta bırakılmalı
    carver = HttpCarver(output_dir=tmp_path / "extracted")
    seg = b"\x17\x03\x03" + b"\xaa" * 1400
    seq = 5_000_000
    for i in range(200):  # ~280 KB, ilk segment hiç gelmiyor (seq boşluğu)
        carver.feed(_tcp_pkt(SERVER_IP, 443, CLIENT_IP, 50010, seq=seq + 1 + i * len(seg), payload=seg))
    flows = list(carver._flows.values())
    assert len(flows) == 1 and flows[0].dropped
    assert not flows[0].streams  # tamponlar boşaltıldı, yeniden biriktirme yok


def test_carver_large_reversed_window_drains_fast(tmp_path: Path):
    # 3000 segment ters sırada gelince sıralama döngüsüne girmeden birleştirilmeli
    import time as _time

    carver = HttpCarver(output_dir=tmp_path / "extracted")
    body = bytes(range(256)) * 3000  # 768 KB
    req = b"GET /big.bin HTTP/1.1\r\nHost: example.com\r\n\r\n"
    head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode()
    carver.feed(_tcp_pkt(CLIENT_IP, 50020, SERVER_IP, 80, seq=100, flags="S"))
    carver.feed(_tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50020, seq=900, flags="SA"))
    carver.feed(_tcp_pkt(CLIENT_IP, 50020, SERVER_IP, 80, seq=101, payload=req))
    wire = head + body
    chunks = [(901 + off, wire[off : off + 256]) for off in range(0, len(wire), 256)]
    start = _time.perf_counter()
    carved = []
    for s, data in reversed(chunks):
        carved += carver.feed(_tcp_pkt(SERVER_IP, 80, CLIENT_IP, 50020, seq=s, payload=data))
    assert _time.perf_counter() - start < 10
    assert len(carved) == 1
    assert carved[0]["sha256"] == hashlib.sha256(body).hexdigest()
