# TDown

Oltalama (phishing) ve marka taklidi yapan alan adları için **takedown ihbar
sürecini hızlandıran** bir yardımcı araç.

Bir alan adı girilir, araç kısa bir teknik inceleme yapar ve ihbarı üç kanala
göndermeye hazır hâle getirir. **Araç hiçbir zaman kendisi göndermez** — hazır
formu ve hazır e-posta taslaklarını önünüze koyar, "Gönder" tuşuna analist
basar.

---

## Neden bu araç?

Dijital risk koruma (DRP) ekiplerinde bir phishing alan adı tespit edildikten
sonra tekrar eden bir iş yükü doğar: WHOIS/DNS bakılır, abuse adresi bulunur,
aynı rapor metni üç ayrı kanala elle yazılır. Bu adımlar hem zaman alır hem de
elle yazıldığı için tutarsızlaşır.

TDown bu tekrarı ortadan kaldırır, ancak **karar verme yetkisini analistte
bırakır**. Gönderme eylemi bilinçli olarak otomatikleştirilmemiştir: yanlış
pozitif bir ihbar, masum bir alan adının kapatılmasına yol açabilir.

---

## Ekran akışı

```
   Alan adı  ──►  Run recon  ──►  Sonuç paneli  ──►  3 buton
                                   IP / Hosting
                                   Registrar
                                   Cloudflare?
                                   Abuse contact
```

### Üç buton

| # | Buton | Ne yapar |
|---|-------|----------|
| 1 | **Cloudflare form** | `abuse.cloudflare.com/phishing` formunu açar ve 10 alanı doldurur. Göndermez. |
| 2 | **Abuse contact mail** | RDAP'ten bulunan abuse adresine, İngilizce rapor dolu bir `mailto:` açar. |
| 3 | **USOM ihbar** | `ihbar@usom.gov.tr` adresine, Türkçe rapor dolu bir `mailto:` açar. |

> **Webmail kullanıyorsanız:** `mailto:` bağlantıları işletim sisteminin
> varsayılan posta uygulamasını açar (Windows'ta genellikle Outlook). Mailbux,
> Gmail gibi tarayıcı tabanlı bir posta kullanıyorsanız butonlar yerine
> sayfanın altındaki **açılır önizlemeleri** kullanın: alıcı, konu ve gövde
> ayrı ayrı kopyalanabilir kutulardadır.

---

## Kurulum

```bash
pip install -r requirements.txt
```

```bash
python -m playwright install chromium
```

```bash
cp .env.example .env
```

`.env` içindeki ad ve kurum bilgisi raporların imzasında kullanılır. `.env`
dosyası `.gitignore` içindedir, depoya gönderilmez.

## Çalıştırma

```bash
streamlit run app.py
```

Alan adını yazıp **Run recon**'a basın. Sonra ihbar türünü seçin ve —
biliyorsanız — taklit edilen markayı, meşru adresi ve sayfada **gerçekten
gördüğünüz** kişisel veri alanlarını girin. Hepsi isteğe bağlıdır.

---

## İhbar türleri

| Tür | Ne zaman kullanılır |
|-----|---------------------|
| **Brand impersonation & phishing** | Gerçek bir markanın kopyası, kimlik bilgisi topluyor |
| **Fraud / scam site** | Sahte mağaza, sahte yatırım, haksız para veya veri elde etme |
| **Malware distribution** | Site zararlı dosya dağıtıyor (sahte APK, dropper) |

Seçim; konu satırını, "Abuse Type" değerini, açıklama cümlesini ve sonuç
cümlesini değiştirir — hem İngilizce hem Türkçe raporda. Yapının geri kalanı
aynı kalır.

---

## Rapor formatı ve temel ilke: **uydurma yasağı**

Rapor şablonu, kurum içi CTI/DRP doktrinine (`TAKEDOWNER.md`) dayanır. Tek bir
kural her şeyi belirler:

> Eksik bir alan bir **bulgudur**; uydurulmuş bir alan, masum bir alan adının
> kapatılmasına yol açabilecek **yanlış bir rapordur.**

Bu yüzden araç bilmediği hiçbir şeyi doldurmaz:

| Bölüm | Kaynak | Boş bırakılırsa |
|-------|--------|-----------------|
| Taklit edilen marka | Analist girer | Marka adı geçen cümle **tamamen çıkarılır**, jenerik cümle yazılır |
| Toplanan kişisel veriler | Analist girer | Paragraf **hiç yazılmaz** |
| Meşru adres | Analist girer | `Could not be verified.` yazılır |
| Kanıt listesi | **Aracın gerçekten topladıkları** | Sadece elde edilenler listelenir |

Örneğin ekran görüntüsü alınmadıysa rapor "Screenshot" yazmaz; hosting bilgisi
çözülemediyse o satır hiç görünmez.

<details>
<summary>Örnek rapor (İngilizce)</summary>

```
Subject: Phishing Abuse Report - ornek-phishing.com (Brand Impersonation)

Dear Abuse Team,

I would like to report the domain ornek-phishing.com for phishing activity
and brand impersonation.

Abuse Type:
Phishing

Abusive Domain
ornek-phishing.com

Abusive URL
https://ornek-phishing.com/login

Description
The reported website impersonates the legitimate Example Bank service by
copying its branding, logos, design and visual identity in order to deceive
users.

The phishing website collects sensitive personal information including:
* Full name
* National ID number
* Card number

Legitimate Target
https://www.example-bank.com

Evidence Included
* WHOIS/RDAP record
* DNS records
* Hosting / ASN attribution

Based on these findings, I believe this domain is being used for phishing and
credential harvesting through brand impersonation.

I kindly request that you investigate this domain and take the appropriate
action in accordance with your Abuse Policy.
...
```
</details>

---

## Mimari

Dört dosya, ~1000 satır. Bilinçli olarak sade tutulmuştur.

```
app.py              Streamlit arayüzü (3 buton)
tdown/recon.py      DNS, RDAP, hosting, abuse contact, Cloudflare tespiti
tdown/report.py     İki dilde rapor şablonları + mailto üretimi
tdown/cfform.py     Cloudflare formunu CDP ile doldurur
```

### Recon neler yapar

- **DNS**: A ve NS kayıtları. Sistem çözücüsü engelliyse `1.1.1.1` / `8.8.8.8`'e düşer.
- **RDAP**: registrar, kayıt tarihi ve `abuse` rolündeki e-posta adresi.
- **IP RDAP**: hosting sağlayıcısı ve ağın abuse adresi.
- **Cloudflare tespiti**: üç bağımsız sinyal — nameserver deseni
  (`*.ns.cloudflare.com`), `cf-ray` / `server: cloudflare` başlıkları ve
  Cloudflare'in yayımladığı IP aralıkları.

Her adım kendi hatasını yutar; tek bir servisin cevap vermemesi taramayı
düşürmez.

---

## Geliştirme sırasında çözülen teknik problemler

Bu bölüm, aracın neden bu şekilde tasarlandığını açıklar.

### 1. Cloudflare formu otomasyon tarayıcısında açılmıyor

Cloudflare, abuse formunun JavaScript paketlerini otomasyon tarayıcılarına
**403** ile veriyor:

```
403  /assets/PhishingMalwareForm-*.js
403  /assets/attestation-fields-*.js
```

Sayfa iskeleti geliyor, ancak React uygulaması hiç `mount` olmuyor — yani
doldurulacak bir form alanı oluşmuyor. Paketlenmiş Chromium, gerçek Edge ve
gerçek Brave ile ayrı ayrı denendi, üçünde de aynı sonuç alındı.

**Çözüm:** Yeni bir tarayıcı başlatmak yerine, aracın kendi başlattığı gerçek
bir tarayıcıya **CDP (Chrome DevTools Protocol)** ile bağlanmak. O tarayıcı bot
doğrulamasını geçtiği için form normal şekilde yüklenir ve doldurulabilir.
Tarayıcı, günlük profile dokunmamak için ayrı bir profil dizininde
(`.browser-profile/`) çalıştırılır.

### 2. Playwright, Streamlit içinde kilitleniyordu

Playwright'ın senkron API'si, Streamlit'in script thread'inde çalışan asyncio
döngüsüyle çakışıyor ve hata vermeden kilitleniyordu. Tüm tarayıcı işi **ayrı
bir Python sürecine** taşındı; arayüz yalnızca süreci başlatıp sonucu okur.

### 3. Alt sürecin boru (pipe) kilidi

Alt süreç `capture_output=True` ile çalıştırıldığında, başlattığı tarayıcı boru
tutamaçlarını miras alıyor ve Python süreci bitse bile boru EOF vermiyordu —
arayüz tarayıcı kapanana kadar bekliyordu. Alt sürecin çıktısı `DEVNULL`'a
alındı; iletişim `result.json` ve log dosyası üzerinden yapılıyor.

### 4. Form alan adları doğrulandı, tahmin edilmedi

Cloudflare formunun element `id`'leri dinamik üretiliyor
(`base-ui-_r_1o_` gibi) ve her yüklemede değişiyor. Bu yüzden yalnızca kararlı
olan `name` attribute'u kullanılıyor. Alan adları canlı formdan okunarak
doğrulandı:

`name`, `email`, `email2`, `title`, `company`, `tele`, `urls`,
`justification`, `original_work`, `comments`, `reported_user_agent`

---

## Analistin elinde kalanlar

Araç bilinçli olarak şunları **yapmaz**:

- E-posta göndermez — `mailto:` taslağı açar, gönderme tuşuna analist basar.
- Cloudflare formunu göndermez — Turnstile doğrulaması ve Submit analiste ait.
- CAPTCHA çözmez.

Ayrıca dikkat edilmesi gereken bir nokta: Cloudflare formunda
**"forward my report to the website owner"** kutusu varsayılan olarak
işaretli gelir. Bu seçenek ihbarı sitenin sahibine iletir, yani saldırganı
uyarabilir. Araç bu kutuya dokunmaz; kararı analiste bırakır ve arayüzde
uyarı gösterir.

---

## Bilinen sınırlar

- Cloudflare butonu için Playwright ve Chromium tabanlı bir tarayıcı gerekir.
  İlk kullanımda açılan pencerede bot doğrulaması bir kez çözülmelidir.
- Formdaki ülke seçimi ve onay kutuları özel bileşenlerdir; ülke otomatik
  seçilir, iletme onayları analiste bırakılır.
- `mailto:` gövdeleri ~1.0–1.3 KB'dır ve yaygın e-posta istemcilerinin
  sınırları içindedir; çok uzun raporlarda bazı istemciler kırpabilir.
- USOM ihbarları `ihbar@usom.gov.tr` adresine gider. Türkiye'de siber olay
  hizmetleri `siberguvenlik.gov.tr` adresine taşınmaktadır; gerekirse
  `tdown/report.py` içindeki `USOM_EMAIL` sabiti değiştirilebilir.

### Kod üzerinde çalışırken

Streamlit `app.py`'yi kaydettiğinizde yeniden yükler, ancak `tdown/` altındaki
modülleri `sys.modules` içinde önbellekte tutar. `tdown/` içinde değişiklik
yaptıysanız **Streamlit'i yeniden başlatın**.

---

## Kullanım sorumluluğu

Bu araç, yalnızca **tespit edilmiş ve doğrulanmış** kötü amaçlı alan adları
için hazırlanmıştır. Abuse ihbarı, alan adının erişime kapatılmasıyla
sonuçlanabilen bir süreçtir; bu nedenle her ihbar gönderilmeden önce insan
tarafından kontrol edilir ve gönderme kararı analiste aittir.

Şüpheli siteler incelenirken izole bir tarayıcı profili kullanılmalı, oltalama
sayfalarına gerçek kimlik bilgisi girilmemelidir.

---

## Kullanılan teknolojiler

Python 3 · Streamlit · Playwright (CDP) · dnspython · requests · RDAP
