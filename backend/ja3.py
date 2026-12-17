"""
TLS ClientHello Ayrıştırıcı ve JA3 Parmak İzi Hesaplayıcı.

Bilgisayar Ağları ve Siber Güvenlik Notu:
    JA3 (Salesforce tarafından geliştirilmiş), TLS el sıkışmasındaki istemci
    `ClientHello` mesajının şifresiz alanlarından (TLS sürümü, şifre paketleri,
    uzantı türleri, eliptik eğriler ve nokta biçimleri) üretilen bir istemci
    parmak izidir:
        SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
    Değerler onluk (decimal) olarak '-' ile birleştirilir; RFC 8701 GREASE
    değerleri (0x0a0a, 0x1a1a, ... 0xfafa) çıkarılır ve sonuç MD5 ile özetlenir.

Güvenlik Notu:
    Tüm ağ verisi saldırgan kontrolünde kabul edilir. Her uzunluk alanı katı
    sınır kontrolünden geçer; kesik veya bozuk paketlerde asla istisna fırlatılmaz.
"""

from __future__ import annotations

import hashlib
from typing import Any

from backend.parser import sanitize_hostname


def is_grease(value: int) -> bool:
    """RFC 8701 GREASE (0x0a0a, 0x1a1a, ..., 0xfafa) değeri ise True döner."""
    return (value & 0x0F0F) == 0x0A0A and ((value >> 8) & 0xFF) == (value & 0xFF)


def parse_client_hello(payload: bytes) -> dict[str, Any] | None:
    """
    Ham TCP yükünden tam bir TLS ClientHello mesajını elle ayrıştırır.

    Dönen sözlük:
        {
            "version": int,               # ClientHello legacy_version (ör. 771 = 0x0303)
            "ciphers": list[int],         # Tüm cipher suite değerleri (GREASE dahil ham liste)
            "extensions": list[int],      # Tüm uzantı türleri (GREASE dahil ham liste)
            "supported_groups": list[int],# Uzantı 10 (elliptic_curves / supported_groups)
            "ec_point_formats": list[int],# Uzantı 11 (ec_point_formats)
            "sni": str | None,            # Doğrulanmış SNI alan adı (varsa)
        }

    Eksik/kesik veya geçersiz TLS verisinde None döner, asla istisna fırlatmaz.
    """
    # shortcut: JA3 requires the complete ClientHello in a single TCP segment; a ClientHello split across TCP segments returns None.
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        return None
    buf = bytes(payload)
    total_len = len(buf)
    if total_len < 9:
        return None

    # TLS Kayıt Başlığı (5 bayt): content_type(1) + version(2) + length(2)
    if buf[0] != 0x16:  # Handshake
        return None
    if buf[1] != 0x03:  # SSL 3.0 / TLS 1.x
        return None
    rec_len = int.from_bytes(buf[3:5], "big")
    if rec_len < 4:
        return None

    # El Sıkışma Başlığı (4 bayt): handshake_type(1) + length(3)
    if buf[5] != 0x01:  # ClientHello
        return None
    hs_len = int.from_bytes(buf[6:9], "big")
    hs_end = 9 + hs_len
    # Eksiksiz ClientHello gereklidir; kayıt veya TCP segmenti kesikse None dön
    if hs_len < 38 or hs_end > 5 + rec_len or hs_end > total_len:
        return None

    # ClientHello gövdesi: legacy_version(2) + random(32)
    legacy_version = int.from_bytes(buf[9:11], "big")
    pos = 9 + 2 + 32
    if pos > hs_end:
        return None

    # session_id (1 bayt uzunluk + içerik)
    if pos + 1 > hs_end:
        return None
    sid_len = buf[pos]
    pos += 1 + sid_len
    if pos > hs_end:
        return None

    # cipher_suites (2 bayt uzunluk + 2 baytlık öğeler)
    if pos + 2 > hs_end:
        return None
    cs_len = int.from_bytes(buf[pos : pos + 2], "big")
    pos += 2
    if cs_len % 2 != 0 or pos + cs_len > hs_end:
        return None
    ciphers: list[int] = [
        int.from_bytes(buf[i : i + 2], "big") for i in range(pos, pos + cs_len, 2)
    ]
    pos += cs_len

    # compression_methods (1 bayt uzunluk + içerik)
    if pos + 1 > hs_end:
        return None
    comp_len = buf[pos]
    pos += 1 + comp_len
    if pos > hs_end:
        return None

    extensions: list[int] = []
    supported_groups: list[int] = []
    ec_point_formats: list[int] = []
    sni: str | None = None

    if pos < hs_end:
        if pos + 2 > hs_end:
            return None
        ext_total_len = int.from_bytes(buf[pos : pos + 2], "big")
        pos += 2
        ext_end = pos + ext_total_len
        if ext_end > hs_end:
            return None

        while pos < ext_end:
            if pos + 4 > ext_end:
                return None
            ext_type = int.from_bytes(buf[pos : pos + 2], "big")
            ext_len = int.from_bytes(buf[pos + 2 : pos + 4], "big")
            pos += 4
            next_ext = pos + ext_len
            if next_ext > ext_end:
                return None

            extensions.append(ext_type)

            if ext_type == 0x0000 and sni is None:  # server_name (SNI)
                if pos + 2 <= next_ext:
                    sni_list_len = int.from_bytes(buf[pos : pos + 2], "big")
                    sni_pos = pos + 2
                    sni_end = sni_pos + sni_list_len
                    if sni_end <= next_ext:
                        while sni_pos + 3 <= sni_end:
                            name_type = buf[sni_pos]
                            name_len = int.from_bytes(buf[sni_pos + 1 : sni_pos + 3], "big")
                            sni_pos += 3
                            if sni_pos + name_len > sni_end:
                                break
                            if name_type == 0x00:
                                try:
                                    decoded = buf[sni_pos : sni_pos + name_len].decode("ascii")
                                    sni = sanitize_hostname(decoded, strip_trailing_dot=False)
                                except UnicodeDecodeError:
                                    sni = None
                                break
                            sni_pos += name_len

            elif ext_type == 0x000A:  # supported_groups (elliptic_curves)
                if pos + 2 <= next_ext:
                    grp_len = int.from_bytes(buf[pos : pos + 2], "big")
                    grp_start = pos + 2
                    if grp_len % 2 == 0 and grp_start + grp_len <= next_ext:
                        supported_groups = [
                            int.from_bytes(buf[i : i + 2], "big")
                            for i in range(grp_start, grp_start + grp_len, 2)
                        ]

            elif ext_type == 0x000B:  # ec_point_formats
                if pos + 1 <= next_ext:
                    fmt_len = buf[pos]
                    fmt_start = pos + 1
                    if fmt_start + fmt_len <= next_ext:
                        ec_point_formats = list(buf[fmt_start : fmt_start + fmt_len])

            pos = next_ext

    return {
        "version": legacy_version,
        "ciphers": ciphers,
        "extensions": extensions,
        "supported_groups": supported_groups,
        "ec_point_formats": ec_point_formats,
        "sni": sni,
    }


def ja3_string(hello: dict[str, Any]) -> str:
    """
    Ayrıştırılmış ClientHello sözlüğünden GREASE değerleri ayıklanmış JA3 metnini üretir:
        `SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats`
    """
    version = str(int(hello["version"]))
    ciphers = "-".join(str(int(v)) for v in hello.get("ciphers", []) if not is_grease(int(v)))
    extensions = "-".join(str(int(v)) for v in hello.get("extensions", []) if not is_grease(int(v)))
    groups = "-".join(str(int(v)) for v in hello.get("supported_groups", []) if not is_grease(int(v)))
    formats = "-".join(str(int(v)) for v in hello.get("ec_point_formats", []))
    return f"{version},{ciphers},{extensions},{groups},{formats}"


def ja3_hash(hello_or_string: dict[str, Any] | str) -> str:
    """JA3 metninin (veya ClientHello sözlüğünün) 32 karakterlik MD5 özetini döner."""
    raw = hello_or_string if isinstance(hello_or_string, str) else ja3_string(hello_or_string)
    return hashlib.md5(raw.encode("ascii"), usedforsecurity=False).hexdigest()
