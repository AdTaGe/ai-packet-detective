"""
Uçtan uca endpoint testi (çalışan bir sunucuya karşı).

Kullanım (proje kökünden, sunucu ayrı bir terminalde çalışırken):
    venv\\Scripts\\python.exe tests\\live_endpoints.py [http://127.0.0.1:8000] [--no-ai]

Paket yakalama testleri Npcap + (genellikle) yönetici yetkisi ister; yetki yoksa
sniffer testi "ATLANDI" olarak raporlanır, diğer testler yine çalışır.
"""

import json
import sys
import time
import urllib.error
import urllib.request

BASE = next((a for a in sys.argv[1:] if a.startswith("http")), "http://127.0.0.1:8000").rstrip("/")
RUN_AI = "--no-ai" not in sys.argv
BLOCKED = ["npcap packet driver", "qos packet scheduler", "wfp", "filter driver",
           "ndis light-weight filter", "wan miniport", "wi-fi direct", "6to4",
           "teredo", "ip-https", "hata ayıklayıcısı", "bluetooth"]
results: list[tuple[str, str, str]] = []


def call(method: str, path: str, body: dict | None = None, timeout: float = 120):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    elapsed = time.perf_counter() - t0
    try:
        payload = json.loads(raw)
    except ValueError:
        payload = raw.decode(errors="replace")
    return status, payload, elapsed


def check(name: str, ok: bool, detail: str = "", skip: bool = False) -> None:
    results.append(("ATLANDI" if skip else ("GEÇTİ" if ok else "KALDI"), name, detail))


def looks_raw(text: str) -> bool:
    """Kullanıcıya ham API hata JSON'u sızıyor mu?"""
    return any(s in text for s in ("{'error'", '{"error"', "NOT_FOUND.", "UNAVAILABLE.", "RESOURCE_EXHAUSTED."))


def main() -> None:
    # --- 1. /api/interfaces + filtre ---
    st, d, _ = call("GET", "/api/interfaces")
    ifaces = d.get("interfaces", []) if isinstance(d, dict) else []
    check("GET /api/interfaces 200 ve liste dolu", st == 200 and len(ifaces) > 0, f"{len(ifaces)} arayüz")
    leaked = [i["label"] for i in ifaces if any(b in (i["label"] + i.get("description", "")).lower() for b in BLOCKED)]
    check("Sanal alt sürücüler filtrelenmiş", not leaked, "; ".join(leaked[:3]) or "temiz")

    # --- 2. Sniffer doğrulama hataları ---
    st, d, _ = call("POST", "/api/sniffer/start", {"interface": ""})
    check("start: boş arayüz reddedilir", st in (400, 422), f"HTTP {st}")
    st, d, _ = call("POST", "/api/sniffer/start", {"interface": "YOK_BOYLE_BIR_KART"})
    check("start: geçersiz arayüz anlaşılır hata döner", st >= 400 and isinstance(d, dict) and d.get("error"),
          f"HTTP {st}: {str(d.get('error', ''))[:80] if isinstance(d, dict) else d}")

    # --- 3. Gerçek yakalama + anında durdurma ---
    real = next((i for i in ifaces if i["is_up"] and i["ip"] and not i["ip"].startswith(("127.", "169.254."))), None)
    if real is None:
        check("start/stop gerçek arayüzde", False, "IPv4'lü aktif arayüz yok", skip=True)
    else:
        st, d, _ = call("POST", "/api/sniffer/start", {"interface": real["id"], "label": real["label"]})
        if st != 200:
            check("start: gerçek arayüz", False, f"HTTP {st}: {d.get('error', '')[:120]}", skip=True)
        else:
            check("start: gerçek arayüz", d.get("is_running") is True, real["label"][:60])
            call("GET", "/api/interfaces")  # biraz trafik üret
            time.sleep(3)
            _, s, _ = call("GET", "/api/stats")
            check("Paketler yakalanıyor", s["summary"]["total_captured_packets"] > 0,
                  f"{s['summary']['total_captured_packets']} paket")
            st, d, t = call("POST", "/api/sniffer/stop")
            check("stop: anında döner (<0.5 sn)", st == 200 and d.get("is_running") is False and t < 0.5, f"{t*1000:.0f} ms")
            st, d, _ = call("POST", "/api/sniffer/start", {"interface": real["id"]})
            check("stop'tan hemen sonra yeniden start", st == 200 and d.get("is_running") is True, f"HTTP {st}")
            st, d, t = call("POST", "/api/sniffer/stop")
            check("ikinci stop", st == 200 and d.get("is_running") is False, f"{t*1000:.0f} ms")
    st, d, _ = call("POST", "/api/sniffer/stop")
    check("stop: zaten durmuşken çökmez", st == 200 and d.get("is_running") is False)

    # --- 4. AI uç noktaları ---
    st, _, _ = call("POST", "/api/ai/chat", {"question": "x", "mode": "gecersiz"})
    check("AI: geçersiz mod reddedilir", st == 422, f"HTTP {st}")
    st, _, _ = call("POST", "/api/ai/analyze", {"question": "x"})
    check("POST /api/ai/analyze (spesifikasyonda yok)", st == 404, f"HTTP {st} — AI uç noktaları /api/ai/chat ve /api/ai/explain-packet")
    if RUN_AI:
        pkt = {"id": 1, "protocol": "TCP", "src_ip": "198.51.100.23", "dst_ip": "192.0.2.10",
               "src_port": 40000, "dst_port": 4444, "tcp_flags": "SYN", "info": "TCP SYN -> 4444"}
        answers = {}
        for mode in ("soc", "egitim"):
            st, d, t = call("POST", "/api/ai/chat", {"question": "Şüpheli bir şey var mı?", "mode": mode})
            text = d.get("answer") or d.get("error", "")
            answers[mode] = text
            check(f"AI chat ({mode})", st == 200 and d.get("ok") and not looks_raw(text),
                  f"{t:.1f} sn, model={d.get('model')}, {len(text)} karakter" if d.get("ok") else text[:120])
            st, d, t = call("POST", "/api/ai/explain-packet", {"packet": pkt, "mode": mode})
            text = d.get("answer") or d.get("error", "")
            check(f"AI explain-packet ({mode})", st == 200 and d.get("ok") and not looks_raw(text),
                  f"{t:.1f} sn, {len(text)} karakter" if d.get("ok") else text[:120])
        if all(answers.values()):
            check("SOC modu eğitim modundan kısa", len(answers["soc"]) < len(answers["egitim"]),
                  f"soc={len(answers['soc'])} / egitim={len(answers['egitim'])} karakter")

    # --- Rapor ---
    width = max(len(n) for _, n, _ in results)
    for status, name, detail in results:
        print(f"[{status:7}] {name:<{width}}  {detail}")
    failed = sum(s == "KALDI" for s, _, _ in results)
    print(f"\nToplam: {len(results)} | Kalan: {failed} | Atlanan: {sum(s == 'ATLANDI' for s, _, _ in results)}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
