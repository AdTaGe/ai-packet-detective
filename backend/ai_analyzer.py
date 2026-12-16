"""
Google Gemini Yapay Zeka Analiz Motoru (`google-genai` SDK).

Önemli Not:
    Bu modül, Google'ın güncel `google-genai` (`from google import genai`) SDK'sını
    ve sıralı yedekli (fallback) Gemini Flash model listesini kullanır.
    Eski ve kullanımdan kaldırılan `google-generativeai` kütüphanesi KULLANILMAZ.

Mimari Notu:
    Yapay zeka çağrıları dış ağ (HTTPS) isteği yaptığı için bloklayıcıdır.
    FastAPI'nin canlı WebSocket paket akışını geciktirmemek adına SDK çağrıları
    `asyncio.to_thread()` ile iş parçacığı havuzunda (thread pool) çalıştırılır.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import time
from typing import Any, Literal

logger = logging.getLogger(__name__)

# Güncel Google GenAI SDK importu
try:
    from google import genai
    from google.genai import errors as genai_errors
    from google.genai import types

    APIError = genai_errors.APIError
    GENAI_AVAILABLE = True
    GENAI_IMPORT_ERROR: str | None = None
except Exception as exc:  # pragma: no cover - ortam bağımlı
    genai = None  # type: ignore[assignment]
    genai_errors = None  # type: ignore[assignment]
    types = None  # type: ignore[assignment]
    APIError = None  # type: ignore[assignment]
    GENAI_AVAILABLE = False
    GENAI_IMPORT_ERROR = str(exc)


# Öncelik sırasına göre denenecek Gemini modelleri: birincil gemini-2.5-pro, 503/429'da gemini-2.5-flash.
# Son iki model güvenlik ağıdır: bazı yeni API anahtarlarında 2.5 modelleri 404 verir; 404 anında atlanır.
MODEL_CANDIDATES: list[str] = [
    "gemini-2.5-pro",
    "gemini-2.5-flash",
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
]
MAX_RETRIES_PER_MODEL = 3
REQUEST_TIMEOUT_MS = 30_000  # SDK varsayılanında zaman aşımı yok; yoğunlukta istek sonsuza kadar asılı kalabilir
TOTAL_BUDGET_SECONDS = 90  # Tüm deneme/yedek zinciri için üst sınır; kullanıcı dakikalarca beklemesin

AIMode = Literal["soc", "egitim"]

# Eğitim modu: Öğretici açıklamalar, port/protokol ve bayrak tanımları içerir
SYSTEM_INSTRUCTION_EGITIM = (
    "Sen kıdemli bir Siber Güvenlik Analisti ve Bilgisayar Ağları uzmanısın. "
    "Sana verilen canlı ağ trafiği özetini, protokol dağılımını ve güvenlik uyarılarını "
    "analiz ederek kullanıcıya net, teknik ama anlaşılır Türkçe yanıtlar ver. "
    "Gerekirse TCP bayrakları, port numaraları ve protokollerin ne anlama geldiğini kısaca açıkla."
)

# SOC Uzman modu: Kısa, doğrudan, operasyonel triyaj çıktısı (temel terim tanımı yapmaz)
# SOC modunda tüm yanıtlar (sohbet + paket/uyarı açıklama) bu tek formata uyar
SOC_RESPONSE_FORMAT = (
    "- **İletişim Özeti:** Kaynak -> Hedef (IP:port) ve servis/kurum tahmini (ör. Google, Cloudflare, yerel ağ)\n"
    "- **Baskın Protokol / Aktivite:** Öne çıkan protokol ve ne yapıldığı (tek cümle)\n"
    "- **Anomali & Risk Kararı:** Temiz / Şüpheli / Kritik — tek cümlelik gerekçe\n"
    "- **Aksiyon:** Yalnızca gerekliyse tek satırlık somut adım; gerekmiyorsa bu maddeyi hiç yazma"
)

SYSTEM_INSTRUCTION_SOC = (
    "Sen kıdemli bir SOC (Güvenlik Operasyon Merkezi) analistisin ve yalnızca triyaj çıktısı üretirsin. "
    "KESİN KURALLAR: Selamlama, giriş cümlesi, kendini tanıtma ('Merhaba', 'Kıdemli bir analist olarak...', "
    "'İnceledim' vb.) ve kapanış/özet paragrafı YAZMA. Temel terimleri tanımlama ('443 HTTPS portudur' gibi). "
    "Başlık (#) kullanma. Yanıtın doğrudan ilk maddeyle başlasın ve en fazla 4 kısa maddeden oluşsun, "
    "her madde en fazla 1-2 kısa cümle. Türkçe yaz. Format:\n"
    + SOC_RESPONSE_FORMAT
)
SOC_PROMPT_TAIL = "Yanıtı yalnızca sistem talimatındaki 4 maddelik SOC formatında ver; giriş ve kapanış cümlesi yazma."


class AIAnalyzer:
    """
    Ağ paketlerini ve canlı trafik özetlerini Gemini modelleriyle yorumlayan sınıf.
    Geçici sunucu hatalarında üstel geri çekilme (exponential backoff) ile yeniden dener,
    gerekirse sıradaki yedek modele geçer ve kullanıcıya her zaman güvenli Türkçe mesaj döner.
    """

    def __init__(self) -> None:
        self._client: Any = None
        self._cached_key: str | None = None

    @staticmethod
    def _get_api_key() -> str:
        """Ortam değişkeninden geçerli GEMINI_API_KEY değerini okur."""
        key = (os.getenv("GEMINI_API_KEY") or "").strip().strip('"').strip("'")
        if not key or key.lower() in ("buraya_anahtari_girin", "buraya_anahtar_gelecek", "your_api_key_here", "your_gemini_api_key_here", "changeme"):
            return ""
        return key

    def is_configured(self) -> bool:
        """Geçerli bir API anahtarı ve SDK mevcutsa True döner."""
        return GENAI_AVAILABLE and bool(self._get_api_key())

    def _get_client(self) -> tuple[Any | None, dict[str, Any] | None]:
        """
        Gerekirse `genai.Client` örneğini oluşturur.
        SDK eksikse veya API anahtarı tanımlı değilse kontrollü hata yanıtı döner.
        """
        if not GENAI_AVAILABLE or genai is None or types is None:
            return None, {
                "ok": False,
                "code": "SDK_MISSING",
                "error": (
                    f"google-genai SDK kurulu değil ({GENAI_IMPORT_ERROR}). "
                    "Lütfen 'pip install google-genai' komutunu çalıştırın."
                ),
            }

        api_key = self._get_api_key()
        if not api_key:
            return None, {
                "ok": False,
                "code": "MISSING_API_KEY",
                "error": (
                    "GEMINI_API_KEY bulunamadı veya henüz ayarlanmadı. "
                    "Proje kökündeki '.env.example' dosyasını '.env' olarak kopyalayıp "
                    "Google AI Studio'dan (aistudio.google.com) aldığınız ücretsiz API "
                    "anahtarını ekleyin ve sunucuyu yeniden başlatın."
                ),
            }

        # Anahtar değiştiyse veya istemci henüz oluşturulmadıysa yeni Client başlat
        if self._client is None or self._cached_key != api_key:
            self._client = genai.Client(
                api_key=api_key, http_options=types.HttpOptions(timeout=REQUEST_TIMEOUT_MS)
            )
            self._cached_key = api_key

        return self._client, None

    @staticmethod
    def _extract_error_code(exc: Exception) -> int | None:
        """Mümkünse `google.genai.errors.APIError` içindeki HTTP durum kodunu okur."""
        if APIError is not None and isinstance(exc, APIError):
            code = getattr(exc, "code", None)
            if isinstance(code, int):
                return code
        code = getattr(exc, "code", None)
        return code if isinstance(code, int) else None

    @classmethod
    def _classify_error(cls, exc: Exception) -> str:
        """
        Hata türünü yeniden deneme / yedek model politikasına göre sınıflandırır:
            - 'auth': 401/403 veya geçersiz API anahtarı -> hemen dön (retry/fallback yok)
            - 'not_found': 404/NOT_FOUND -> retry yapmadan hemen sıradaki modele geç
            - 'transient': 503/429/500 veya zaman aşımı -> backoff ile retry, bitince fallback
            - 'other': Diğer hatalar -> retry/fallback yapmadan güvenli hata dön
        """
        code = cls._extract_error_code(exc)
        lower = str(exc).lower()

        # Bazı geçersiz anahtar hataları HTTP 400 ile dönebildiğinden anahtar imzalarını önce kontrol et
        if code in (401, 403) or any(
            token in lower
            for token in ("401", "403", "api_key_invalid", "invalid api key", "permission_denied", "unauthenticated")
        ):
            return "auth"

        if code == 404 or any(token in lower for token in ("404", "not_found", "not found")):
            return "not_found"

        if (
            code in (429, 500, 503, 504)
            or isinstance(exc, TimeoutError)
            or any(
                token in lower
                for token in (
                    "503",
                    "unavailable",
                    "overloaded",
                    "429",
                    "resource_exhausted",
                    "quota",
                    "rate limit",
                    "too many requests",
                    "500",
                    "internal",
                    "504",
                    "timeout",
                    "timed out",
                    "deadline_exceeded",
                )
            )
        ):
            return "transient"

        # SDK ağ hataları (httpx/httpx2: bağlantı koptu, okuma zaman aşımı) çoğu zaman boş mesajla gelir
        if isinstance(exc, (ConnectionError, TimeoutError)) or type(exc).__module__.split(".")[0] in ("httpx", "httpx2"):
            return "transient"

        return "other"

    @classmethod
    def _map_api_error(cls, exc: Exception) -> dict[str, Any]:
        """
        Gemini API hatalarını kullanıcı dostu Türkçe mesajlara çevirir.
        Ham hata/JSON içeriği kullanıcıya ASLA gönderilmez; yalnızca sunucu loguna yazılır.
        """
        code = cls._extract_error_code(exc)
        raw = str(exc)
        lower = raw.lower()

        logger.error("Gemini API çağrısı başarısız (code=%s): %s", code, raw)

        # Geçersiz veya yetkisiz API anahtarı (HTTP 401 / 403)
        if code in (401, 403) or any(
            token in lower
            for token in ("401", "403", "api_key_invalid", "invalid api key", "permission_denied", "unauthenticated")
        ):
            return {
                "ok": False,
                "code": "INVALID_API_KEY",
                "error": (
                    "GEMINI_API_KEY geçersiz veya yetkisiz görünüyor. Lütfen '.env' dosyasındaki "
                    "anahtarı Google AI Studio üzerinden kontrol edin."
                ),
            }

        # Hizmet geçici olarak yoğun (HTTP 503 / UNAVAILABLE / overloaded)
        if code == 503 or any(token in lower for token in ("503", "unavailable", "overloaded")):
            return {
                "ok": False,
                "code": "SERVICE_UNAVAILABLE",
                "error": (
                    "Gemini servisi şu an yoğun (503). Yedek modeller de denendi ancak yanıt alınamadı; "
                    "lütfen birkaç saniye sonra tekrar deneyin."
                ),
            }

        # Ücretsiz katman istek limiti (HTTP 429 / RESOURCE_EXHAUSTED)
        if code == 429 or any(
            token in lower for token in ("429", "resource_exhausted", "quota", "rate limit", "too many requests")
        ):
            return {
                "ok": False,
                "code": "RATE_LIMIT",
                "error": (
                    "Gemini API ücretsiz katman istek sınırına (429 - Rate Limit) ulaşıldı. "
                    "Lütfen yaklaşık 30-60 saniye bekleyip sorunuzu tekrar gönderin."
                ),
            }

        # Model bulunamadı / kullanılamıyor (HTTP 404 / NOT_FOUND)
        if code == 404 or any(token in lower for token in ("404", "not_found", "not found")):
            return {
                "ok": False,
                "code": "MODEL_UNAVAILABLE",
                "error": (
                    "Tanımlı Gemini modellerine şu anda erişilemiyor. "
                    "Lütfen daha sonra tekrar deneyin veya API hesabınızın model erişimini kontrol edin."
                ),
            }

        # İnternet / bağlantı / zaman aşımı hataları
        if isinstance(exc, TimeoutError) or code == 504 or any(
            token in lower
            for token in ("connection", "timeout", "timed out", "deadline_exceeded", "dns", "urlopen", "network", "getaddrinfo")
        ):
            return {
                "ok": False,
                "code": "NETWORK_ERROR",
                "error": (
                    "Google Gemini API sunucusuna ulaşılamadı veya istek zaman aşımına uğradı. "
                    "İnternet bağlantınızı ve güvenlik duvarı / proxy ayarlarınızı kontrol edin."
                ),
            }

        # Ham hata/JSON kullanıcıya sızdırılmaz; genel Türkçe mesaj dönülür
        return {
            "ok": False,
            "code": "AI_ERROR",
            "error": (
                "Yapay zeka yanıtı alınırken geçici veya beklenmeyen bir hata oluştu. "
                "Lütfen kısa bir süre sonra tekrar deneyin."
            ),
        }

    def _call_gemini_sync(self, prompt: str, mode: AIMode = "soc") -> dict[str, Any]:
        """
        Senkron Gemini API çağrısı (`asyncio.to_thread` ile çağrılmak üzere).
        Sıralı model listesi üzerinde üstel geri çekilme (exponential backoff) ve
        hata türüne göre otomatik yedek model geçişi (fallback) uygular.
        """
        client, err = self._get_client()
        if err is not None:
            return err

        system_instruction = SYSTEM_INSTRUCTION_EGITIM if mode == "egitim" else SYSTEM_INSTRUCTION_SOC
        config = types.GenerateContentConfig(
            system_instruction=system_instruction,
            temperature=0.35 if mode == "egitim" else 0.2,
        )

        last_exc: Exception | None = None
        last_transient_exc: Exception | None = None  # Sondaki 404 "yoğun" mesajını gölgelemesin
        deadline = time.monotonic() + TOTAL_BUDGET_SECONDS

        for model_name in MODEL_CANDIDATES:
            for attempt in range(MAX_RETRIES_PER_MODEL):
                if time.monotonic() > deadline:
                    break
                try:
                    response = client.models.generate_content(
                        model=model_name,
                        contents=prompt,
                        config=config,
                    )
                    answer_text = (getattr(response, "text", None) or "").strip()
                    if not answer_text:
                        return {
                            "ok": False,
                            "code": "EMPTY_RESPONSE",
                            "error": "Yapay zeka boş bir yanıt döndürdü. Lütfen sorunuzu biraz daha açık yazıp tekrar deneyin.",
                        }
                    return {
                        "ok": True,
                        "model": model_name,
                        "answer": answer_text,
                    }
                except Exception as exc:
                    last_exc = exc
                    error_kind = self._classify_error(exc)
                    logger.warning(
                        "Gemini denemesi başarısız (model=%s, deneme=%d/%d, tur=%s): %s",
                        model_name,
                        attempt + 1,
                        MAX_RETRIES_PER_MODEL,
                        error_kind,
                        exc,
                    )

                    # 401/403/geçersiz anahtar: retry veya fallback anlamsız, hemen dön
                    if error_kind == "auth":
                        return self._map_api_error(exc)

                    # 404/NOT_FOUND: model kullanılamıyor, retry yapmadan sıradaki modele geç
                    if error_kind == "not_found":
                        break

                    # Geçici hata (503/429/500/zaman aşımı): üstel geri çekilme + jitter ile yeniden dene
                    if error_kind == "transient":
                        last_transient_exc = exc
                        if attempt < MAX_RETRIES_PER_MODEL - 1:
                            # Üstel geri çekilme: 1s, 2s, (4s...) + küçük rastgele jitter
                            backoff_seconds = (2**attempt) + random.uniform(0.1, 0.5)
                            time.sleep(backoff_seconds)
                            continue
                        # Bu model için 3 deneme tükendi -> sıradaki modele geç
                        break

                    # Sınıflandırılmamış diğer hatalar -> hemen güvenli kullanıcı mesajı dön
                    return self._map_api_error(exc)

        if last_transient_exc is not None or last_exc is not None:
            return self._map_api_error(last_transient_exc or last_exc)  # type: ignore[arg-type]

        return {
            "ok": False,
            "code": "AI_ERROR",
            "error": "Yapay zeka yanıtı alınamadı. Lütfen kısa bir süre sonra tekrar deneyin.",
        }

    async def explain_packet(
        self,
        packet: dict[str, Any],
        alert: dict[str, Any] | None = None,
        mode: AIMode = "soc",
    ) -> dict[str, Any]:
        """
        Tekil bir ağ paketini (ve varsa tetiklediği güvenlik uyarısını)
        seçilen moda ('soc' veya 'egitim') uygun Türkçe formatta analiz eder.
        """
        packet_json = json.dumps(packet, ensure_ascii=False, indent=2)

        if mode == "egitim":
            if alert:
                alert_json = json.dumps(alert, ensure_ascii=False, indent=2)
                prompt = (
                    "Aşağıdaki kural tabanlı güvenlik uyarısını ve bu uyarıyı tetikleyen ağ paketini analiz et:\n\n"
                    f"### Tetiklenen Güvenlik Uyarısı:\n```json\n{alert_json}\n```\n\n"
                    f"### İlgili Ağ Paketi:\n```json\n{packet_json}\n```\n\n"
                    "Lütfen şunları açık ve maddeler halinde yanıtla:\n"
                    "1. Bu uyarı tam olarak ne anlama geliyor ve neden tehlikeli olabilir?\n"
                    "2. Paketteki IP, port, protokol ve bayrak (varsa) detayları ne anlatıyor?\n"
                    "3. Bu bir gerçek saldırı mı yoksa yanlış pozitif (false positive) olabilir mi?\n"
                    "4. Kullanıcı hangi doğrulama veya korunma adımlarını atmalı?"
                )
            else:
                prompt = (
                    "Aşağıdaki yakalanmış tekil ağ paketini bir siber güvenlik analisti olarak incele ve "
                    "öğretici ama öz bir dille açıkla:\n\n"
                    f"```json\n{packet_json}\n```\n\n"
                    "Lütfen şunları belirt:\n"
                    "1. Bu paket ne iş yapıyor (kim kiminle, hangi protokol/port üzerinden konuşuyor)?\n"
                    "2. Varsa TCP bayrakları, port numarası veya DNS/HTTP bilgisi ne anlama geliyor?\n"
                    "3. Güvenlik açısından normal mi yoksa dikkat edilmesi gereken bir nokta var mı?"
                )
        else:
            # SOC Uzman modu: kısa, operasyonel triyaj (temel terim tanımı yok)
            if alert:
                alert_json = json.dumps(alert, ensure_ascii=False, indent=2)
                prompt = (
                    "Aşağıdaki IDS uyarısını ve ilişkili paketi SOC triyaj formatında değerlendir:\n\n"
                    f"### Uyarı:\n```json\n{alert_json}\n```\n\n"
                    f"### Paket:\n```json\n{packet_json}\n```\n\n"
                    "Risk kararında gerçek tehdit mi olası false positive mi olduğunu belirt. "
                    + SOC_PROMPT_TAIL
                )
            else:
                prompt = (
                    "Aşağıdaki tekil ağ paketini SOC triyaj formatında değerlendir:\n\n"
                    f"```json\n{packet_json}\n```\n\n"
                    + SOC_PROMPT_TAIL
                )

        return await asyncio.to_thread(self._call_gemini_sync, prompt, mode)

    async def chat(
        self,
        question: str,
        traffic_summary: dict[str, Any],
        history: list[dict[str, str]] | None = None,
        mode: AIMode = "soc",
    ) -> dict[str, Any]:
        """
        Kullanıcının doğal dildeki sorusunu, hafızadaki son 500 paketin istatistiksel
        özeti ve tetiklenen alarmlarla birleştirerek seçilen analiz modunda Gemini'ye iletir.
        """
        cleaned_question = (question or "").strip()
        if not cleaned_question:
            return {
                "ok": False,
                "code": "EMPTY_QUESTION",
                "error": "Lütfen yapay zeka asistanına sormak istediğiniz bir soru yazın.",
            }

        summary_json = json.dumps(traffic_summary, ensure_ascii=False, indent=2)

        # Kısa sohbet geçmişini (son 6 mesaj) bağlam sürekliliği için ekle
        history_block = ""
        if history:
            recent_turns = history[-6:]
            lines: list[str] = []
            for turn in recent_turns:
                role = "Kullanıcı" if turn.get("role") == "user" else "Analist"
                content = str(turn.get("content", "")).strip()[:400]
                if content:
                    lines.append(f"- {role}: {content}")
            if lines:
                history_block = "### Önceki Sohbet Özeti:\n" + "\n".join(lines) + "\n\n"

        if mode == "egitim":
            closing_instruction = (
                "Eğer henüz hiç paket yakalanmadıysa bunu kibarca belirt ve kullanıcıya sniffer'ı başlatmasını öner. "
                "Veriler varsa somut IP adresleri, portlar, protokol sayıları ve alarmlara atıf yaparak yanıtla."
            )
        else:
            closing_instruction = (
                "Henüz paket yakalanmadıysa yalnızca tek cümleyle sniffer'ın başlatılması gerektiğini belirt. "
                "Veri varsa somut IP/port/alarm verilerine dayan. " + SOC_PROMPT_TAIL
            )

        prompt = (
            "Aşağıda kullanıcının yerel bilgisayarından canlı olarak yakalanan son ağ trafiğinin "
            "istatistiksel özeti ve IDS güvenlik uyarıları yer almaktadır:\n\n"
            f"### Canlı Ağ Trafiği Özeti (Son 500 Paket Tamponu):\n```json\n{summary_json}\n```\n\n"
            f"{history_block}"
            f"### Kullanıcının Sorusu:\n{cleaned_question}\n\n"
            f"{closing_instruction}"
        )

        return await asyncio.to_thread(self._call_gemini_sync, prompt, mode)
