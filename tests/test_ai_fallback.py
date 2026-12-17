"""
Gemini retry + yedek model (fallback) mantığının çevrimdışı testi (gerçek API çağrısı yapmaz).

Kullanım (proje kökünden):
    venv\\Scripts\\python.exe -m pytest tests\\test_ai_fallback.py -q
"""

from __future__ import annotations

import os
import sys

import httpx2
import pytest
from google.genai import errors

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from backend import ai_analyzer as mod  # noqa: E402


def _api_error(code: int, status: str) -> errors.APIError:
    return errors.APIError(
        code,
        {"error": {"code": code, "message": f"{status} hata", "status": status}},
    )


class _FakeModels:
    def __init__(self, script: dict[str, list]):
        self.script = script
        self.calls: list[str] = []

    def generate_content(self, model, contents, config):
        self.calls.append(model)
        outcome = self.script[model].pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return type("R", (), {"text": outcome})()


def _run_script(script: dict[str, list]):
    fake = _FakeModels(script)
    analyzer = mod.AIAnalyzer()
    analyzer._get_client = lambda: (type("C", (), {"models": fake})(), None)
    return analyzer._call_gemini_sync("soru"), fake.calls


@pytest.fixture(autouse=True)
def _stub_gemini_env_and_sleep(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-anahtari")
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)


def test_model_candidate_priority():
    m1, m2, _, _ = mod.MODEL_CANDIDATES
    assert (m1, m2) == ("gemini-2.5-pro", "gemini-2.5-flash")


def test_503_retries_same_model_before_fallback():
    m1, m2, _, _ = mod.MODEL_CANDIDATES
    res, calls = _run_script({m1: [_api_error(503, "UNAVAILABLE")] * 2 + ["tamam"]})
    assert res["ok"] and res["model"] == m1 and calls == [m1] * 3

    res2, calls2 = _run_script({m1: [_api_error(503, "UNAVAILABLE")] * 3, m2: ["yedek"]})
    assert res2["ok"] and res2["model"] == m2 and calls2 == [m1] * 3 + [m2]


def test_429_and_404_fallback_and_401_stops_immediately():
    m1, m2, m3, _ = mod.MODEL_CANDIDATES

    res_429, _ = _run_script({m1: [_api_error(429, "RESOURCE_EXHAUSTED")] * 3, m2: ["yedek"]})
    assert res_429["ok"] and res_429["model"] == m2

    res_404, calls_404 = _run_script(
        {m1: [_api_error(404, "NOT_FOUND")], m2: [_api_error(404, "NOT_FOUND")], m3: ["son"]}
    )
    assert res_404["ok"] and calls_404 == [m1, m2, m3]

    res_401, calls_401 = _run_script({m1: [_api_error(401, "UNAUTHENTICATED")]})
    assert not res_401["ok"] and res_401["code"] == "INVALID_API_KEY" and calls_401 == [m1]


def test_timeout_and_all_unavailable_clean_turkish_error():
    m1, m2, m3, m4 = mod.MODEL_CANDIDATES

    res_timeout, calls_timeout = _run_script({m1: [httpx2.ReadTimeout(""), "tamam"]})
    assert res_timeout["ok"] and calls_timeout == [m1, m1]

    res_mixed, _ = _run_script(
        {m1: [_api_error(503, "UNAVAILABLE")] * 3, **{m: [_api_error(404, "NOT_FOUND")] for m in (m2, m3, m4)}}
    )
    assert not res_mixed["ok"] and res_mixed["code"] == "SERVICE_UNAVAILABLE"

    res_all, calls_all = _run_script({m: [_api_error(503, "UNAVAILABLE")] * 3 for m in (m1, m2, m3, m4)})
    assert not res_all["ok"] and len(calls_all) == 12
    assert "{" not in res_all["error"] and "UNAVAILABLE" not in res_all["error"]
