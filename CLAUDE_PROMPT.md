# PROJE ADI: AI Paket Dedektifi (AI-Powered Live Network Traffic Analyzer & IDS)

## 1. PROJE TANIMI VE AMACI

Bu proje, yerel bilgisayarın ağ arayüzünden (Wi-Fi / Ethernet) geçen canlı ağ paketlerini gerçek zamanlı yakalayan, temel ağ protokollerini (TCP, UDP, DNS, HTTP, ICMP, ARP) ayrıştıran, kural tabanlı basit anomali tespiti yapan ve yakalanan trafik özetlerini **Google Gemini API (Ücretsiz Katman)** kullanarak analiz eden siber güvenlik odaklı bir masaüstü/web hibrit izleme aracıdır.

Kullanıcı, tarayıcı üzerinden açılan koyu temalı (SOC / Siber Güvenlik Operasyon Merkezi tarzı) canlı kontrol panelinde akan paketleri görebilmeli, şüpheli durumlar için otomatik uyarılar almalı ve sağ paneldeki yapay zeka asistanına kendi ağ trafiğiyle ilgili doğal dilde sorular sorabilmelidir.

---

## 2. TEKNOLOJİ YIĞINI VE MİMARİ KURALLAR

### Backend (Python)

* **Dil:** Python 3.10+
* **Paket Yakalama (Sniffer):** `scapy` kütüphanesi. (Windows ortamında çalışacağı için `Npcap` sürücüsü ile uyumlu çalışmalıdır. Yönetici izni gerektiren durumlar için kullanıcıya net hata mesajı dönmelidir).
* **Web Sunucusu & API:** `fastapi` ve `uvicorn`.
* **Gerçek Zamanlı Veri Akışı:** `WebSockets` (FastAPI native WebSocket desteği). Yakalanan her paket anında frontend'e stream edilmelidir.
* **Yapay Zeka Entegrasyonu:** Güncel **`google-genai`** Python SDK'sı kullanılmalıdır. (Eski `google-generativeai` kütüphanesi KESİNLİKLE kullanılmayacaktır).
* **Kullanılacak Model:** `gemini-2.5-flash` (Hızlı yanıt süresi ve ücretsiz API katmanı uyumluluğu için).
* **Ortam Değişkenleri:** `python-dotenv` ile `.env` dosyasından `GEMINI_API_KEY` okunmalıdır.

### Frontend (Web Arayüzü - Sıfır Build Karmaşası)

* **Mimari:** Harici bir Node.js/React/Vite kurulumuna gerek kalmadan, doğrudan FastAPI tarafından sunulacak tek sayfalık modern web arayüzü (`static/index.html` veya modular `static/app.js` + `static/style.css`).
* **Tasarım:** Tailwind CSS (CDN üzerinden) + **Vanilla JS** + Chart.js (CDN üzerinden, canlı protokol dağılımı grafiği için).
* **Tema:** Koyu siber güvenlik teması (Dark Mode - `#0b0f19` arka plan, neon yeşil/camgöbeği vurgular, kritik uyarılar için kırmızı rozetler).

---

## 3. KLASÖR VE DOSYA YAPISI

Lütfen projeyi tam olarak aşağıdaki dosya hiyerarşisinde oluştur:

```text
ai-packet-detective/
├── .env.example              # GEMINI_API_KEY="buraya_anahtari_girin" şablonu
├── .gitignore                # .env, __pycache__, venv vb. hariç tutma
├── requirements.txt          # fastapi, uvicorn[standard], scapy, google-genai, python-dotenv, psutil
├── README.md                 # Kurulum (Npcap dahil), çalıştırma ve ekran görüntüsü/mimari açıklamaları
├── backend/
│   ├── __init__.py
│   ├── main.py               # FastAPI sunucusu, WebSocket yöneticisi ve REST endpointleri
│   ├── sniffer.py            # Arka planda ayrı thread'de çalışan Scapy paket yakalayıcı ve ayrıştırıcı
│   ├── anomaly_detector.py   # Kural tabanlı tehdit/anomali tespit motoru
│   └── ai_analyzer.py        # google-genai SDK ile Gemini API entegrasyonu ve bağlam yönetimi
└── static/
    ├── index.html            # Ana SOC kontrol paneli arayüzü
    ├── style.css             # Özel kaydırma çubukları, terminal görünümü ve animasyonlar
    └── app.js                # WebSocket istemcisi, canlı tablo güncelleme, filtreleme ve AI Chat mantığı
```

---

## 4. MODÜLLERİN DETAYLI TEKNİK GEREKSİNİMLERİ

### A. Paket Yakalayıcı (`backend/sniffer.py`)

1. **Ağ Arayüzü Seçimi:** Sistemdeki aktif ağ arayüzlerini (`scapy.all.get_if_list` veya `psutil.net_if_addrs()`) listele. Kullanıcı arayüzden hangi kartı (Wi-Fi, Ethernet vb.) dinleyeceğini seçebilmeli ve Başlat/Durdur butonlarıyla sniffer'ı kontrol edebilmelidir.
2. **Paket Ayrıştırma (Parsing):** Yakalanan her ham paketten şu veriler JSON formatında çıkarılmalıdır:
   * `id`: Artan sıra numarası
   * `timestamp`: Saat:Dakika:Saniye.Milisaniye
   * `src_ip`: Kaynak IP (ARP paketlerinde kaynak MAC/IP)
   * `dst_ip`: Hedef IP
   * `protocol`: `TCP`, `UDP`, `DNS`, `HTTP`, `HTTPS`, `ICMP`, `ARP` veya `OTHER`
   * `src_port` / `dst_port`: Varsa port numaraları (Örn: 80, 443, 53, 22)
   * `length`: Paket boyutu (Byte)
   * `tcp_flags`: TCP paketleri için bayraklar (`SYN`, `SYN-ACK`, `ACK`, `FIN`, `RST`, `PSH`)
   * `info`: İnsan tarafından okunabilir kısa özet (Örn: *DNS Query: google.com*, *TCP SYN -> 443*, *HTTP GET /login.php*)
   * `payload_preview`: Eğer paket şifresiz metin içeriyorsa (HTTP veya düz metin TCP/UDP) ilk 200 karakterlik güvenli önizleme.
3. **Bellek Yönetimi (Ring Buffer):** RAM şişmesini önlemek için son 500 paketi hafızada (`collections.deque(maxlen=500)`) tut. AI asistanına soru sorulduğunda bu son 500 paketin istatistiksel özeti bağlam (context) olarak kullanılacak.

### B. Kural Tabanlı Anomali Tespit Motoru (`backend/anomaly_detector.py`)

Her paket yakalandığında aşağıdaki güvenlik kurallarından geçirilmeli ve eşleşme varsa `alert` objesi üretilmelidir:

1. **Şifresiz Veri / Kimlik Bilgisi Uyarısı (Cleartext HTTP):** Port 80 üzerinden giden HTTP paketlerinde `password`, `user`, `login`, `token`, `auth` gibi anahtar kelimeler geçiyorsa **"Yüksek Risk: Şifresiz Hassas Veri İletimi"** uyarısı üret.
2. **Port Taraması Tespiti (SYN Scan):** Aynı kaynak IP'den son 5 saniye içinde 15'ten fazla farklı porta `SYN` paketi geliyorsa **"Kritik: Olası Port Taraması (SYN Scan)"** uyarısı üret.
3. **ARP Spoofing (Ortadaki Adam) Şüphesi:** Aynı IP adresi için kısa sürede farklı MAC adreslerinden ARP yanıtı (ARP Reply) görülürse **"Kritik: ARP Zehirlenmesi Şüphesi"** uyarısı üret.
4. **Şüpheli / Bilinen Riskli Port Kullanımı:** Telnet (23), FTP (21), veya yaygın zararlı yazılım/ters kabuk (reverse shell) portlarına (4444, 1337, 6667) trafik oluşursa **"Orta Risk: Güvensiz veya Şüpheli Port Trafiği"** uyarısı üret.

### C. Yapay Zeka Analiz Motoru (`backend/ai_analyzer.py`)

1. **SDK ve Model:** `from google import genai` yapısını kullanarak `client = genai.Client()` ile `gemini-2.5-flash` modeline istek at.
2. **Sistem Talimatı (System Instruction):** Modele şu rolü ver: *"Sen kıdemli bir Siber Güvenlik Analisti ve Bilgisayar Ağları uzmanısın. Sana verilen canlı ağ trafiği özetini, protokol dağılımını ve güvenlik uyarılarını analiz ederek kullanıcıya net, teknik ama anlaşılır Türkçe yanıtlar ver. Gerekirse TCP bayrakları, port numaraları ve protokollerin ne anlama geldiğini kısaca açıkla."*
3. **İki Farklı AI İşlevi:**
   * **Tek Tıkla Paket/Uyarı Açıklama:** Kullanıcı tablodaki herhangi bir pakete veya kırmızı uyarıya tıklayıp *"Bunu AI ile Açıkla"* dediğinde, o paketin tüm teknik detayları Gemini'ye gönderilir ve paketin ne yaptığı sade bir dille açıklanır.
   * **Ağ Trafiği ile Sohbet (Chat):** Kullanıcı sağ paneldeki sohbet kutusuna soru yazdığında (Örn: *"Son 1 dakikada en çok hangi IP ile konuştum, şüpheli bir durum var mı?"*), backend hafızadaki son paketlerin özet istatistiklerini (En çok konuşulan IP'ler, protokol sayıları, DNS sorguları ve tetiklenen alarmlar) otomatik olarak prompt'a ekleyip Gemini'den yanıt alır.
4. **Hata Yönetimi:** `GEMINI_API_KEY` eksikse veya ücretsiz kota (rate limit - 429) aşılırsa uygulama çökmemeli, arayüzde kullanıcı dostu bir uyarı göstermelidir.

### D. FastAPI Sunucusu (`backend/main.py`)

* `GET /` -> `static/index.html` dosyasını sunar.
* `GET /api/interfaces` -> Kullanılabilir ağ kartlarını listeler.
* `POST /api/sniffer/start` -> Seçilen arayüzde paket yakalamayı başlatır.
* `POST /api/sniffer/stop` -> Paket yakalamayı durdurur.
* `POST /api/ai/chat` -> Kullanıcının sorusunu + güncel trafik özetini alıp Gemini yanıtını döner.
* `POST /api/ai/explain-packet` -> Seçilen tekil paketin detayını alıp Gemini analizini döner.
* `WS /ws/packets` -> Yakalanan yeni paketleri ve güvenlik alarmlarını anlık olarak tarayıcıya gönderir.

---

## 5. FRONTEND ARAYÜZ TASARIMI (`static/index.html`, `style.css`, `app.js`)

Arayüz tek ekranda (dashboard düzeninde) tüm bilgilere hakim olunacak şekilde tasarlanmalıdır:

1. **Üst Kontrol Çubuğu (Header):**
   * Proje logosu/başlığı ("AI Paket Dedektifi") ve canlı bağlantı durumu göstergesi (Yeşil/Kırmızı nokta).
   * Ağ arayüzü (Interface) seçici dropdown.
   * **Başlat (Start)**, **Durdur (Stop)** ve **Ekranı Temizle (Clear)** butonları.
   * Protokol filtreleme hapları (Tümü, TCP, UDP, DNS, HTTP, ICMP, ARP) ve IP/Metin arama kutusu.
2. **İstatistik ve Uyarı Şeridi (Üst Orta):**
   * 4 adet özet kartı: *Toplam Paket*, *Aktif Protokoller*, *Tespit Edilen Uyarılar*, *Son DNS Sorgusu*.
   * **Canlı Güvenlik Uyarıları (Alerts) Kutusu:** Anomali motorunun yakaladığı uyarılar burada kırmızı/turuncu kartlar halinde belirir. Her kartın yanında *"AI'a Sor"* butonu bulunur.
3. **Ana Trafik Akış Tablosu (Sol / Orta Geniş Alan):**
   * Wireshark benzeri ama çok daha temiz ve modern tablo: `No | Zaman | Kaynak IP:Port | Hedef IP:Port | Protokol (Renkli Badge) | Bayrak/Bilgi | İşlem`.
   * Herhangi bir satıra tıklandığında altında/modalda paketin ham detayları ve **"Bu Paketi AI ile Yorumla"** butonu açılır.
   * Otomatik kaydırma (Auto-scroll) aç/kapa anahtarı.
4. **AI Siber Güvenlik Asistanı Paneli (Sağ Sabit Sütun):**
   * Üstte hazır hızlı soru butonları: *"Trafiğimi Özetle"*, *"Şüpheli Bir Şey Var mı?"*, *"Son DNS Sorgularını Yorumla"*.
   * Ortada mesaj geçmişi (Markdown formatını destekleyen temiz baloncuklar).
   * Altta soru yazma inputu ve gönder butonu.

---

## 6. UYGULAMA VE TESLİMAT ADIMLARI

Lütfen bu spesifikasyona göre:

1. Tüm klasör ve dosyaları eksiksiz, çalışır durumda oluştur.
2. Kodların içine özellikle Bilgisayar Ağları ve Siber Güvenlik öğrenen bir bilgisayar mühendisliği öğrencisinin mantığı kavramasını sağlayacak açıklayıcı Türkçe yorum satırları ekle.
3. `README.md` dosyasında Windows için `Npcap` kurulum gereksinimini, sanal ortam (`venv`) kurulumunu, `.env` dosyasına ücretsiz Google AI Studio API anahtarının nasıl ekleneceğini ve uygulamanın yönetici olarak nasıl başlatılacağını adım adım açıkla.
4. Kodları yazdıktan sonra temel sözdizimi ve import kontrollerini yaparak projenin hatasız ayağa kalktığından emin ol.