"""
Harici Özel IDS Kuralları Yükleyici ve Değerlendirme Motoru (`rules.yaml`).

Güvenlik ve Mimari Notları:
    - Yalnızca `yaml.safe_load` kullanılır; dosya boyutu 1 MB ile sınırlandırılır.
    - Tüm şema/doğrulama hataları istisna fırlatmadan yakalanır; hatalı kural atlanır
      ve Türkçe hata mesajı listeye eklenir.
    - Taşıma yükü (payload) eşleştirmeleri yalnızca ilk 4096 bayt üzerinde yapılır.
    - Açıklama şablonlarında `str.format` asla kullanılmaz; yalnızca bilinen beş
      yer tutucu (`{src_ip}`, `{dst_ip}`, `{src_port}`, `{dst_port}`, `{protocol}`)
      `str.replace` ile güvenli biçimde değiştirilir.
    - Sıcak yeniden yükleme (`reload`) derlenmiş kural listesini tek kilit altında
      atomik olarak değiştirir.
"""

from __future__ import annotations

import ipaddress
import os
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, TypeAlias

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = BASE_DIR / "rules.yaml"

MAX_RULES_FILE_BYTES = 1 * 1024 * 1024  # 1 MB
MAX_PAYLOAD_MATCH_BYTES = 4096

VALID_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})
VALID_PROTOCOLS: frozenset[str] = frozenset(
    {"any", "tcp", "udp", "icmp", "dns", "http", "https", "arp"}
)
ALLOWED_TOP_KEYS: frozenset[str] = frozenset({"rules", "ja3_blocklist"})
ALLOWED_RULE_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "name",
        "severity",
        "enabled",
        "protocol",
        "port",
        "src_port",
        "dst_port",
        "ip",
        "src_ip",
        "dst_ip",
        "payload_contains",
        "payload_regex",
        "description",
        "cooldown_seconds",
    }
)

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_JA3_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$")

IPMatcher: TypeAlias = (
    ipaddress.IPv4Address
    | ipaddress.IPv6Address
    | ipaddress.IPv4Network
    | ipaddress.IPv6Network
)

AlertBuilder: TypeAlias = Callable[[str, str, str, str, dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class CompiledRule:
    """Doğrulanmış ve çalıştırmaya hazır tek bir özel IDS kuralı."""

    id: str
    name: str
    severity: str
    enabled: bool
    protocol: str
    ports: frozenset[int]
    src_ports: frozenset[int]
    dst_ports: frozenset[int]
    ip: IPMatcher | None
    src_ip: IPMatcher | None
    dst_ip: IPMatcher | None
    payload_contains: str | None
    payload_contains_lower: str | None
    payload_regex: re.Pattern[str] | None
    payload_regex_raw: str | None
    description: str
    cooldown_seconds: float

    def conditions_summary(self) -> str:
        """API özeti için kural koşullarının kısa insan-okunur metnini döner."""
        parts: list[str] = []
        if self.ports:
            parts.append(f"port={','.join(str(p) for p in sorted(self.ports))}")
        if self.src_ports:
            parts.append(f"src_port={','.join(str(p) for p in sorted(self.src_ports))}")
        if self.dst_ports:
            parts.append(f"dst_port={','.join(str(p) for p in sorted(self.dst_ports))}")
        if self.ip is not None:
            parts.append(f"ip={self.ip}")
        if self.src_ip is not None:
            parts.append(f"src_ip={self.src_ip}")
        if self.dst_ip is not None:
            parts.append(f"dst_ip={self.dst_ip}")
        if self.payload_contains is not None:
            parts.append(f"payload_contains='{self.payload_contains[:30]}'")
        if self.payload_regex_raw is not None:
            parts.append(f"payload_regex=/{self.payload_regex_raw[:30]}/")
        return ", ".join(parts)


def _parse_port_field(raw: Any, field_name: str, label: str) -> tuple[frozenset[int], str | None]:
    """Tek int veya int listesi biçimindeki port alanını doğrular."""
    if raw is None:
        return frozenset(), None
    if isinstance(raw, bool):
        return frozenset(), f"{label}: '{field_name}' geçersiz port değeri (boolean olamaz)."
    if isinstance(raw, int):
        if 0 <= raw <= 65535:
            return frozenset({raw}), None
        return frozenset(), f"{label}: '{field_name}' 0-65535 aralığında olmalı ({raw})."
    if isinstance(raw, list):
        if not raw:
            return frozenset(), f"{label}: '{field_name}' boş liste olamaz."
        ports: set[int] = set()
        for item in raw:
            if isinstance(item, bool) or not isinstance(item, int) or not (0 <= item <= 65535):
                return frozenset(), f"{label}: '{field_name}' içinde geçersiz port değeri: {item!r}."
            ports.add(item)
        return frozenset(ports), None
    return frozenset(), f"{label}: '{field_name}' tam sayı veya tam sayı listesi olmalı."


def _parse_ip_field(raw: Any, field_name: str, label: str) -> tuple[IPMatcher | None, str | None]:
    """Tek IP veya CIDR dizesini doğrular."""
    if raw is None:
        return None, None
    if not isinstance(raw, str) or not raw.strip():
        return None, f"{label}: '{field_name}' geçerli bir IP veya CIDR metni olmalı."
    val = raw.strip()
    try:
        if "/" in val:
            return ipaddress.ip_network(val, strict=False), None
        return ipaddress.ip_address(val), None
    except ValueError:
        return None, f"{label}: '{field_name}' geçersiz IP/CIDR adresi: '{val}'."


def _parse_packet_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not value or not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or stripped == "-":
        return None
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        return None


def _ip_matches(matcher: IPMatcher, candidate: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> bool:
    if candidate is None:
        return False
    if isinstance(matcher, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return candidate.version == matcher.version and candidate in matcher
    return candidate == matcher


def _render_description(template: str, rule_name: str, packet: dict[str, Any]) -> str:
    """
    Açıklama şablonundaki yalnızca 5 izinli yer tutucuyu `str.replace` ile doldurur.
    `str.format` asla kullanılmaz (format string injection önlemi).
    """
    src_ip = str(packet.get("src_ip") or "-")
    dst_ip = str(packet.get("dst_ip") or "-")
    src_port = "-" if packet.get("src_port") is None else str(packet.get("src_port"))
    dst_port = "-" if packet.get("dst_port") is None else str(packet.get("dst_port"))
    proto = str(packet.get("protocol") or "OTHER")

    if not template:
        return f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} ({proto}) paketinde '{rule_name}' kuralı eşleşti."

    return (
        template.replace("{src_ip}", src_ip)
        .replace("{dst_ip}", dst_ip)
        .replace("{src_port}", src_port)
        .replace("{dst_port}", dst_port)
        .replace("{protocol}", proto)
    )


def load_rules(path: Path | str) -> tuple[list[CompiledRule], set[str], list[str]]:
    """
    Harici YAML kural dosyasını güvenli biçimde okur ve doğrular.

    Asla istisna fırlatmaz; hatalı dosya veya kurallar için Türkçe hata mesajları
    `errors` listesinde döner.

    Returns:
        (derlenmiş_kurallar, ja3_engelli_kümesi, hata_listesi)
    """
    rules_path = Path(path)
    errors: list[str] = []
    compiled_rules: list[CompiledRule] = []
    ja3_blocklist: set[str] = set()

    if not rules_path.exists():
        errors.append(f"Kural dosyası bulunamadı: '{rules_path.name}'.")
        return compiled_rules, ja3_blocklist, errors

    if not rules_path.is_file():
        errors.append(f"Kural yolu bir dosya değil: '{rules_path.name}'.")
        return compiled_rules, ja3_blocklist, errors

    try:
        file_size = rules_path.stat().st_size
    except OSError as exc:
        errors.append(f"Kural dosyası boyutu okunamadı ({rules_path.name}): {exc}")
        return compiled_rules, ja3_blocklist, errors

    if file_size > MAX_RULES_FILE_BYTES:
        errors.append(
            f"Kural dosyası 1 MB üst sınırını aşıyor ({file_size} bayt); yükleme iptal edildi."
        )
        return compiled_rules, ja3_blocklist, errors

    try:
        raw_text = rules_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"Kural dosyası okunamadı ({rules_path.name}): {exc}")
        return compiled_rules, ja3_blocklist, errors

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        errors.append(f"YAML sözdizimi hatası ({rules_path.name}): {exc}")
        return compiled_rules, ja3_blocklist, errors

    if data is None:
        return compiled_rules, ja3_blocklist, errors

    if not isinstance(data, dict):
        errors.append("Kural dosyası üst düzeyde bir YAML eşlemesi (dict) olmalıdır.")
        return compiled_rules, ja3_blocklist, errors

    unknown_top = sorted(set(data.keys()) - ALLOWED_TOP_KEYS)
    if unknown_top:
        errors.append(f"Bilinmeyen üst düzey anahtar(lar): {', '.join(unknown_top)}.")

    # --- rules listesi ---
    raw_rules = data.get("rules", [])
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        errors.append("'rules' alanı bir liste olmalıdır.")
    else:
        seen_ids: set[str] = set()
        for idx, item in enumerate(raw_rules, start=1):
            if not isinstance(item, dict):
                errors.append(f"Kural #{idx}: her kural bir nesne (dict) olmalıdır.")
                continue

            raw_id = item.get("id")
            label = f"Kural '{raw_id}'" if isinstance(raw_id, str) and raw_id else f"Kural #{idx}"

            # Bilinmeyen alanlar
            unknown_keys = sorted(set(item.keys()) - ALLOWED_RULE_KEYS)
            if unknown_keys:
                errors.append(f"{label}: bilinmeyen alan(lar): {', '.join(unknown_keys)}.")
                continue

            # id
            if not isinstance(raw_id, str) or not _RULE_ID_RE.match(raw_id):
                errors.append(
                    f"Kural #{idx}: 'id' zorunludur ve yalnızca [A-Za-z0-9_-] (1-64 karakter) içermelidir."
                )
                continue
            if raw_id in seen_ids:
                errors.append(f"Kural '{raw_id}': yinelenen kural kimliği (atlandı).")
                continue

            # name
            raw_name = item.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                errors.append(f"{label}: 'name' alanı boş olmayan metin olmalıdır.")
                continue

            # severity
            raw_sev = item.get("severity")
            if not isinstance(raw_sev, str) or raw_sev not in VALID_SEVERITIES:
                errors.append(
                    f"{label}: 'severity' geçersiz ({raw_sev!r}); desteklenenler: low, medium, high, critical."
                )
                continue

            # enabled
            raw_enabled = item.get("enabled", True)
            if not isinstance(raw_enabled, bool):
                errors.append(f"{label}: 'enabled' boolean (true/false) olmalıdır.")
                continue

            # protocol
            raw_proto = item.get("protocol", "any")
            if not isinstance(raw_proto, str) or raw_proto not in VALID_PROTOCOLS:
                errors.append(
                    f"{label}: 'protocol' geçersiz ({raw_proto!r}); desteklenenler: {', '.join(sorted(VALID_PROTOCOLS))}."
                )
                continue

            # port / src_port / dst_port
            ports, err = _parse_port_field(item.get("port"), "port", label)
            if err:
                errors.append(err)
                continue
            src_ports, err = _parse_port_field(item.get("src_port"), "src_port", label)
            if err:
                errors.append(err)
                continue
            dst_ports, err = _parse_port_field(item.get("dst_port"), "dst_port", label)
            if err:
                errors.append(err)
                continue

            # ip / src_ip / dst_ip
            ip_rule, err = _parse_ip_field(item.get("ip"), "ip", label)
            if err:
                errors.append(err)
                continue
            src_ip_rule, err = _parse_ip_field(item.get("src_ip"), "src_ip", label)
            if err:
                errors.append(err)
                continue
            dst_ip_rule, err = _parse_ip_field(item.get("dst_ip"), "dst_ip", label)
            if err:
                errors.append(err)
                continue

            # payload_contains
            raw_contains = item.get("payload_contains")
            payload_contains: str | None = None
            payload_contains_lower: str | None = None
            if raw_contains is not None:
                if not isinstance(raw_contains, str) or not raw_contains:
                    errors.append(f"{label}: 'payload_contains' boş olmayan metin olmalıdır.")
                    continue
                payload_contains = raw_contains
                payload_contains_lower = raw_contains.lower()

            # payload_regex
            raw_regex = item.get("payload_regex")
            compiled_regex: re.Pattern[str] | None = None
            if raw_regex is not None:
                if not isinstance(raw_regex, str) or not raw_regex:
                    errors.append(f"{label}: 'payload_regex' boş olmayan metin olmalıdır.")
                    continue
                try:
                    compiled_regex = re.compile(raw_regex)
                except re.error as exc:
                    errors.append(f"{label}: geçersiz 'payload_regex' düzenli ifadesi: {exc}")
                    continue

            # description
            raw_desc = item.get("description", "")
            if raw_desc is None:
                raw_desc = ""
            if not isinstance(raw_desc, str):
                errors.append(f"{label}: 'description' metin olmalıdır.")
                continue

            # cooldown_seconds
            raw_cd = item.get("cooldown_seconds", 60)
            if isinstance(raw_cd, bool) or not isinstance(raw_cd, (int, float)) or raw_cd < 0:
                errors.append(f"{label}: 'cooldown_seconds' 0 veya pozitif bir sayı olmalıdır.")
                continue

            # En az bir koşul (protocol dışında) zorunlu
            has_condition = any(
                (
                    bool(ports),
                    bool(src_ports),
                    bool(dst_ports),
                    ip_rule is not None,
                    src_ip_rule is not None,
                    dst_ip_rule is not None,
                    payload_contains is not None,
                    compiled_regex is not None,
                )
            )
            if not has_condition:
                errors.append(
                    f"{label}: kuralda 'protocol' dışında en az bir koşul "
                    "(port, ip, payload_contains veya payload_regex) bulunmalıdır."
                )
                continue

            seen_ids.add(raw_id)
            compiled_rules.append(
                CompiledRule(
                    id=raw_id,
                    name=raw_name.strip(),
                    severity=raw_sev,
                    enabled=raw_enabled,
                    protocol=raw_proto,
                    ports=ports,
                    src_ports=src_ports,
                    dst_ports=dst_ports,
                    ip=ip_rule,
                    src_ip=src_ip_rule,
                    dst_ip=dst_ip_rule,
                    payload_contains=payload_contains,
                    payload_contains_lower=payload_contains_lower,
                    payload_regex=compiled_regex,
                    payload_regex_raw=raw_regex,
                    description=raw_desc,
                    cooldown_seconds=float(raw_cd),
                )
            )

    # --- ja3_blocklist ---
    raw_ja3 = data.get("ja3_blocklist", [])
    if raw_ja3 is None:
        raw_ja3 = []
    if not isinstance(raw_ja3, list):
        errors.append("'ja3_blocklist' alanı bir liste olmalıdır.")
    else:
        for idx, entry in enumerate(raw_ja3, start=1):
            if not isinstance(entry, str) or not _JA3_HASH_RE.match(entry.strip()):
                errors.append(
                    f"ja3_blocklist #{idx}: geçersiz JA3 özeti ({entry!r}); 32 karakterlik onaltılık (hex) dize olmalı."
                )
                continue
            ja3_blocklist.add(entry.strip().lower())

    return compiled_rules, ja3_blocklist, errors


class RuleEngine:
    """
    Harici `rules.yaml` kurallarını thread-safe biçimde değerlendiren ve
    sıcak yeniden yüklemeyi (`reload`) destekleyen motor.
    """

    def __init__(
        self,
        rules_path: Path | str | None = None,
        alert_builder: AlertBuilder | None = None,
    ) -> None:
        self._explicit_path: Path | None = Path(rules_path) if rules_path is not None else None
        self._alert_builder = alert_builder
        self._lock = threading.Lock()
        self._rules: list[CompiledRule] = []
        self._ja3_blocklist: frozenset[str] = frozenset()
        self._errors: list[str] = []
        self._loaded_path: Path = self._resolve_path()
        self._cooldowns: dict[tuple[str, str, str], float] = {}
        self._time_base: str | None = None
        self._local_alert_counter: int = 0

        self.reload()

    def _resolve_path(self, override: Path | str | None = None) -> Path:
        if override is not None:
            return Path(override)
        if self._explicit_path is not None:
            return self._explicit_path
        env_path = os.environ.get("RULES_FILE", "").strip()
        if env_path:
            return Path(env_path)
        return DEFAULT_RULES_PATH

    def reload(self, path: Path | str | None = None) -> dict[str, Any]:
        """Kural dosyasını diskten yeniden okur ve derlenmiş listeyi atomik olarak değiştirir."""
        target = self._resolve_path(path)
        rules, ja3_set, errors = load_rules(target)
        with self._lock:
            self._rules = rules
            self._ja3_blocklist = frozenset(ja3_set)
            self._errors = errors
            self._loaded_path = target
            self._cooldowns.clear()
        return self.get_status()

    def reset(self) -> None:
        """Oturum sıfırlandığında kural cooldown tablosunu temizler."""
        with self._lock:
            self._cooldowns.clear()
            self._time_base = None
            self._local_alert_counter = 0

    def is_ja3_blocklisted(self, ja3_hash: str | None) -> bool:
        """Verilen JA3 özetinin `ja3_blocklist` içinde olup olmadığını thread-safe kontrol eder."""
        if not ja3_hash:
            return False
        with self._lock:
            return ja3_hash.lower() in self._ja3_blocklist

    def get_ja3_blocklist(self) -> frozenset[str]:
        with self._lock:
            return self._ja3_blocklist

    def get_status(self) -> dict[str, Any]:
        """`/api/rules` ve `/api/rules/reload` uç noktalarının yanıt yapısını döner."""
        with self._lock:
            summaries = [
                {
                    "id": rule.id,
                    "name": rule.name,
                    "severity": rule.severity,
                    "enabled": rule.enabled,
                    "protocol": rule.protocol,
                    "conditions": rule.conditions_summary(),
                }
                for rule in self._rules
            ]
            return {
                "rules": summaries,
                "ja3_blocklist_count": len(self._ja3_blocklist),
                "errors": list(self._errors),
                "path": self._loaded_path.name,
            }

    def _default_build_alert(
        self,
        rule_id: str,
        severity: str,
        title: str,
        description: str,
        packet: dict[str, Any],
    ) -> dict[str, Any]:
        """`AnomalyDetector.build_alert` verilmediğinde birebir aynı uyarı yapısını üretir."""
        self._local_alert_counter += 1
        packet_snapshot = {
            "id": packet.get("id"),
            "timestamp": packet.get("timestamp"),
            "src_ip": packet.get("src_ip"),
            "dst_ip": packet.get("dst_ip"),
            "src_port": packet.get("src_port"),
            "dst_port": packet.get("dst_port"),
            "protocol": packet.get("protocol"),
            "length": packet.get("length"),
            "tcp_flags": packet.get("tcp_flags"),
            "info": packet.get("info"),
            "payload_preview": packet.get("payload_preview"),
            "src_mac": packet.get("src_mac"),
            "dst_mac": packet.get("dst_mac"),
            "dns_query": packet.get("dns_query"),
            "icmp_type": packet.get("icmp_type"),
        }
        return {
            "id": self._local_alert_counter,
            "timestamp": packet.get("timestamp") or datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "rule_id": rule_id,
            "severity": severity,
            "title": title,
            "description": description,
            "src_ip": packet.get("src_ip", "-"),
            "dst_ip": packet.get("dst_ip", "-"),
            "protocol": packet.get("protocol", "OTHER"),
            "packet_id": packet.get("id"),
            "packet_snapshot": packet_snapshot,
        }

    def evaluate(
        self,
        parsed_packet: dict[str, Any],
        payload_bytes: bytes = b"",
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """
        Ayrıştırılmış bir paketi tüm aktif harici kurallara karşı değerlendirir.

        Args:
            parsed_packet: `PacketSniffer._parse_packet` çıktısı.
            payload_bytes: Taşıma katmanı ham yükü (yalnızca ilk 4096 bayt taranır).
            now: Opsiyonel paket yakalama zamanı (epoch sn); None ise monotonic saat kullanılır.
        """
        time_base = "wall" if now is None else "capture"
        ts = time.monotonic() if now is None else float(now)

        with self._lock:
            rules = list(self._rules)
            if self._time_base != time_base:
                self._cooldowns.clear()
                self._time_base = time_base

        if not rules:
            return []

        pkt_proto = str(parsed_packet.get("protocol") or "").strip().lower()
        src_ip_str = str(parsed_packet.get("src_ip") or "-")
        dst_ip_str = str(parsed_packet.get("dst_ip") or "-")
        src_port = parsed_packet.get("src_port")
        dst_port = parsed_packet.get("dst_port")
        if isinstance(src_port, bool) or not isinstance(src_port, int):
            src_port = None
        if isinstance(dst_port, bool) or not isinstance(dst_port, int):
            dst_port = None

        src_ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        dst_ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        ip_parsed = False

        payload_text: str | None = None
        payload_lower: str | None = None

        matched_rules: list[CompiledRule] = []
        for rule in rules:
            if not rule.enabled:
                continue

            # 1) Protokol
            if rule.protocol != "any" and pkt_proto != rule.protocol:
                continue

            # 2) Port koşulları
            if rule.ports and (src_port not in rule.ports and dst_port not in rule.ports):
                continue
            if rule.src_ports and src_port not in rule.src_ports:
                continue
            if rule.dst_ports and dst_port not in rule.dst_ports:
                continue

            # 3) IP / CIDR koşulları
            if rule.ip is not None or rule.src_ip is not None or rule.dst_ip is not None:
                if not ip_parsed:
                    src_ip_obj = _parse_packet_ip(src_ip_str)
                    dst_ip_obj = _parse_packet_ip(dst_ip_str)
                    ip_parsed = True
                if rule.ip is not None and not (
                    _ip_matches(rule.ip, src_ip_obj) or _ip_matches(rule.ip, dst_ip_obj)
                ):
                    continue
                if rule.src_ip is not None and not _ip_matches(rule.src_ip, src_ip_obj):
                    continue
                if rule.dst_ip is not None and not _ip_matches(rule.dst_ip, dst_ip_obj):
                    continue

            # 4) Taşıma yükü koşulları (yalnızca ilk 4096 bayt)
            if rule.payload_contains_lower is not None or rule.payload_regex is not None:
                if payload_text is None:
                    if payload_bytes:
                        payload_text = payload_bytes[:MAX_PAYLOAD_MATCH_BYTES].decode("latin-1")
                    else:
                        payload_text = ""
                    payload_lower = payload_text.lower()
                if rule.payload_contains_lower is not None:
                    assert payload_lower is not None
                    if rule.payload_contains_lower not in payload_lower:
                        continue
                if rule.payload_regex is not None:
                    if rule.payload_regex.search(payload_text) is None:
                        continue

            matched_rules.append(rule)

        if not matched_rules:
            return []

        alerts: list[dict[str, Any]] = []
        for rule in matched_rules:
            cd_key = (rule.id, src_ip_str, dst_ip_str)
            with self._lock:
                last_sent = self._cooldowns.get(cd_key)
                if last_sent is not None and (ts - last_sent) < rule.cooldown_seconds:
                    continue
                self._cooldowns[cd_key] = ts
                # Cooldown tablosunun sınırsız büyümesini engelle
                if len(self._cooldowns) > 20_000:
                    expired = [k for k, t_val in self._cooldowns.items() if (ts - t_val) > 300.0]
                    for k in expired:
                        self._cooldowns.pop(k, None)

            desc = _render_description(rule.description, rule.name, parsed_packet)
            if self._alert_builder is not None:
                alert = self._alert_builder(rule.id, rule.severity, rule.name, desc, parsed_packet)
            else:
                with self._lock:
                    alert = self._default_build_alert(
                        rule.id, rule.severity, rule.name, desc, parsed_packet
                    )
            alerts.append(alert)

        return alerts
