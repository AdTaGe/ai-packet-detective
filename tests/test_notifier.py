"""
İsteğe bağlı webhook uyarı bildiricisi (`backend/notifier.py`) birim testleri.
Tüm HTTP çağrıları monkeypatch ile engellenir — gerçek ağ trafiği oluşmaz.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Any

from backend.notifier import NOTIFY_OFFLINE_ALERTS, WebhookNotifier


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FakeResponse:
    def __init__(self, status: int = 200) -> None:
        self.status = status

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: Any) -> None:
        return None

    def read(self) -> bytes:
        return b"ok"


def _sample_alert(
    *,
    rule_id: str = "syn_scan",
    severity: str = "critical",
    src_ip: str = "192.0.2.55",
    dst_ip: str = "198.51.100.10",
) -> dict[str, Any]:
    return {
        "id": 1,
        "timestamp": "12:34:56.000",
        "rule_id": rule_id,
        "severity": severity,
        "title": "Kritik: Olası Port Taraması (SYN Scan)",
        "description": f"{src_ip} tarama yapıyor",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": "TCP",
    }


def test_disabled_when_unset_or_invalid_scheme(monkeypatch, caplog):
    calls: list[Any] = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: calls.append(a))
    monkeypatch.delenv("ALERT_WEBHOOK_URL", raising=False)

    with caplog.at_level(logging.INFO, logger="backend.notifier"):
        notifier = WebhookNotifier()

    assert notifier.enabled is False
    assert notifier.notify_sync(_sample_alert()) is False
    assert calls == []
    assert any("devre dışı" in rec.message for rec in caplog.records)

    # Geçersiz şema (ftp://) reddedilmeli ve URL loga sızmamalı
    secret_ftp = "ftp://example.com/secret-token-xyz"
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="backend.notifier"):
        bad = WebhookNotifier(webhook_url=secret_ftp)
    assert bad.enabled is False
    assert all("secret-token-xyz" not in rec.getMessage() for rec in caplog.records)


def test_payload_shapes_discord_slack_and_generic(monkeypatch):
    sent: list[tuple[str, dict[str, Any]]] = []

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 5.0):
        assert timeout == 5.0
        sent.append((req.full_url, json.loads(req.data.decode("utf-8"))))
        return _FakeResponse(204)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    alert = _sample_alert(severity="high", rule_id="cleartext_http")

    # Discord (discord.com ve discordapp.com)
    for url in (
        "https://discord.com/api/webhooks/111111/fake-discord-token",
        "https://discordapp.com/api/webhooks/222222/fake-discord-token",
    ):
        sent.clear()
        n = WebhookNotifier(webhook_url=url)
        assert n.webhook_format == "discord"
        assert n.notify_sync(alert) is True
        assert len(sent) == 1
        payload = sent[0][1]
        assert payload["username"] == "AI Packet Detective"
        assert "content" in payload and "192.0.2.55" in payload["content"]

    # Slack
    sent.clear()
    n_slack = WebhookNotifier(webhook_url="https://hooks.slack.com/services/T000/B000/FAKE")
    assert n_slack.webhook_format == "slack"
    assert n_slack.notify_sync(alert) is True
    assert len(sent) == 1
    assert "text" in sent[0][1] and "192.0.2.55" in sent[0][1]["text"]

    # Generic JSON
    sent.clear()
    n_gen = WebhookNotifier(webhook_url="https://webhook.example.com/alerts")
    assert n_gen.webhook_format == "generic"
    assert n_gen.notify_sync(alert) is True
    assert len(sent) == 1
    assert sent[0][1]["source"] == "ai-packet-detective"
    assert sent[0][1]["alert"]["rule_id"] == "cleartext_http"


def test_only_high_and_critical_and_offline_default(monkeypatch):
    calls = 0

    def _fake_urlopen(req, timeout=5.0):
        nonlocal calls
        calls += 1
        return _FakeResponse(200)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    notifier = WebhookNotifier(webhook_url="https://webhook.example.com/hook")

    # Medium tetiklememeli
    assert notifier.notify_sync(_sample_alert(severity="medium", rule_id="risky_port")) is False
    assert calls == 0

    # Çevrimdışı PCAP uyarısı varsayılan olarak gönderilmemeli
    assert NOTIFY_OFFLINE_ALERTS is False
    assert notifier.notify_sync(_sample_alert(severity="critical"), offline=True) is False
    assert calls == 0

    # High ve Critical tetiklemeli
    assert notifier.notify_sync(_sample_alert(severity="high", rule_id="icmp_flood", src_ip="192.0.2.1")) is True
    assert notifier.notify_sync(_sample_alert(severity="critical", rule_id="syn_scan", src_ip="192.0.2.2")) is True
    assert calls == 2


def test_rate_limiting_per_key_cooldown_and_global_cap(monkeypatch):
    calls = 0

    def _fake_urlopen(req, timeout=5.0):
        nonlocal calls
        calls += 1
        return _FakeResponse(200)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    clock = _FakeClock(start=1000.0)
    notifier = WebhookNotifier(
        webhook_url="https://webhook.example.com/hook",
        cooldown_seconds=300.0,
        global_limit=10,
        global_window_seconds=60.0,
        clock=clock,
    )

    # Aynı (rule_id, src_ip) 300 sn boyunca bastırılır
    a1 = _sample_alert(rule_id="syn_scan", src_ip="192.0.2.10")
    assert notifier.notify_sync(a1) is True
    clock.advance(299.0)
    assert notifier.notify_sync(a1) is False
    clock.advance(2.0)  # toplam 301 sn
    assert notifier.notify_sync(a1) is True
    assert calls == 2

    # Yeni dakika penceresine geç ve genel 10 mesaj/dakika sınırını doğrula
    clock.advance(61.0)
    sent_in_burst = 0
    for i in range(15):
        ok = notifier.notify_sync(_sample_alert(rule_id="icmp_flood", src_ip=f"198.51.100.{i + 1}"))
        if ok:
            sent_in_burst += 1
    assert sent_in_burst == 10

    # 61 sn sonra tekrar gönderilebilir olmalı
    clock.advance(61.0)
    assert notifier.notify_sync(_sample_alert(rule_id="icmp_flood", src_ip="203.0.113.99")) is True


def test_failure_logged_without_leaking_url(monkeypatch, caplog):
    secret_token = "SUPER_SECRET_WEBHOOK_TOKEN_999"
    secret_url = f"https://discord.com/api/webhooks/999/{secret_token}"

    def _failing_urlopen(req, timeout=5.0):
        raise urllib.error.URLError(f"connection refused to {secret_url}")

    monkeypatch.setattr(urllib.request, "urlopen", _failing_urlopen)
    notifier = WebhookNotifier(webhook_url=secret_url)

    with caplog.at_level(logging.WARNING, logger="backend.notifier"):
        result = notifier.notify_sync(_sample_alert())

    assert result is False
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "discord.com/***" in warnings[0]
    assert secret_token not in warnings[0]
