"""
Gemini retry + yedek model (fallback) mantığının çevrimdışı testi (gerçek API çağrısı yapmaz).

Kullanım (proje kökünden):
    venv\\Scripts\\python.exe tests\\test_ai_fallback.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["GEMINI_API_KEY"] = "test-anahtari"

from google.genai import errors  # noqa: E402

from backend import ai_analyzer as mod  # noqa: E402

mod.time.sleep = lambda _s: None  # backoff beklemelerini testte atla


def api_error(code: int, status: str) -> errors.APIError:
    return errors.APIError(code, {"error": {"code": code, "message": f"{status} hata", "status": status}})


class FakeModels:
    def __init__(self, script):
        self.script, self.calls = script, []

    def generate_content(self, model, contents, config):
        self.calls.append(model)
        outcome = self.script[model].pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return type("R", (), {"text": outcome})()


def run(script):
    fake = FakeModels(script)
    analyzer = mod.AIAnalyzer()
    analyzer._get_client = lambda: (type("C", (), {"models": fake})(), None)
    return analyzer._call_gemini_sync("soru"), fake.calls


m1, m2, m3, m4 = mod.MODEL_CANDIDATES
assert (m1, m2) == ("gemini-2.5-pro", "gemini-2.5-flash"), mod.MODEL_CANDIDATES

# 503 iki kez, üçüncü denemede başarı -> aynı modelde kalır
res, calls = run({m1: [api_error(503, "UNAVAILABLE")] * 2 + ["tamam"]})
assert res["ok"] and res["model"] == m1 and calls == [m1] * 3, (res, calls)

# Ana model 3 kez 503 -> yedek modele geçer
res, calls = run({m1: [api_error(503, "UNAVAILABLE")] * 3, m2: ["yedek"]})
assert res["ok"] and res["model"] == m2 and calls == [m1] * 3 + [m2], (res, calls)

# 429 da retry/fallback tetikler
res, calls = run({m1: [api_error(429, "RESOURCE_EXHAUSTED")] * 3, m2: ["yedek"]})
assert res["ok"] and res["model"] == m2, (res, calls)

# 404 -> retry yapmadan hemen sıradaki modele
res, calls = run({m1: [api_error(404, "NOT_FOUND")], m2: [api_error(404, "NOT_FOUND")], m3: ["son"]})
assert res["ok"] and calls == [m1, m2, m3], (res, calls)

# 401 -> retry/fallback yok, hemen anlaşılır hata
res, calls = run({m1: [api_error(401, "UNAUTHENTICATED")]})
assert not res["ok"] and res["code"] == "INVALID_API_KEY" and calls == [m1], (res, calls)

# Ağ hatası (boş mesajlı httpx2 zaman aşımı) da geçici sayılır ve yeniden denenir
import httpx2  # noqa: E402

res, calls = run({m1: [httpx2.ReadTimeout(""), "tamam"]})
assert res["ok"] and calls == [m1, m1], (res, calls)

# 503 sonrası yedekler 404 verirse kullanıcı "model yok" değil "yoğun" mesajı görür
res, calls = run({m1: [api_error(503, "UNAVAILABLE")] * 3, **{m: [api_error(404, "NOT_FOUND")] for m in (m2, m3, m4)}})
assert not res["ok"] and res["code"] == "SERVICE_UNAVAILABLE", (res, calls)

# Hepsi 503 -> kullanıcıya ham JSON sızmayan Türkçe mesaj
res, calls = run({m: [api_error(503, "UNAVAILABLE")] * 3 for m in (m1, m2, m3, m4)})
assert not res["ok"] and len(calls) == 12, (res, calls)
assert "{" not in res["error"] and "UNAVAILABLE" not in res["error"], res["error"]

print("Tüm fallback testleri geçti. Son hata mesajı:", res["error"])
