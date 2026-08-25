"""Rapor metinleri ve mailto baglantilari.

Ingilizce sablon TAKEDOWNER.md doktrininden birebir alinmistir. Kural:
sadece GERCEKTEN gozlemlenen sey rapora girer. Marka veya PII alani
verilmezse ilgili cumle/paragraf tamamen CIKARILIR -- uydurma yapilmaz.

Uc ihbar turu var; degisen sey sadece konu, ihlal adi, aciklama cumlesi ve
sonuc cumlesidir. Yapinin geri kalani ayni kalir.
"""
from __future__ import annotations

from urllib.parse import quote

from .recon import Recon

USOM_EMAIL = "ihbar@usom.gov.tr"

# Cloudflare'in abuse formunda ayri bir "dolandiricilik" kategorisi yok;
# ucu de "Phishing & Malware" altina gider.
CATEGORIES: dict[str, dict] = {
    "phishing": {
        "label": "Brand impersonation & phishing",
        "en": {
            "subject": "Phishing Abuse Report - {domain} (Brand Impersonation)",
            "type": "Phishing",
            "intro": ("I would like to report the domain {domain} for phishing "
                      "activity and brand impersonation."),
            "desc_brand": ("The reported website impersonates the legitimate "
                           "{brand} service by copying its branding, logos, "
                           "design and visual identity in order to deceive "
                           "users."),
            "desc_plain": ("The reported website is being used to deceive "
                           "users by impersonating a legitimate service."),
            "pii_lead": ("The phishing website collects sensitive personal "
                         "information including:"),
            "conclusion": ("Based on these findings, I believe this domain is "
                           "being used for phishing and credential harvesting "
                           "through brand impersonation."),
        },
        "tr": {
            "subject": "Oltalama/Marka Taklidi Ihbari - {domain}",
            "type": "Oltalama (Phishing) / Marka Taklidi",
            "intro": ("{domain} alan adinin oltalama (phishing) ve marka "
                      "taklidi amaciyla kullanildigini bildirmek isterim."),
            "desc_brand": ("Soz konusu web sitesi, mesru {brand} hizmetinin "
                           "marka kimligini, logolarini ve gorsel tasarimini "
                           "kopyalayarak kullanicilari yaniltmaktadir."),
            "desc_plain": ("Soz konusu web sitesi, mesru bir hizmeti taklit "
                           "ederek kullanicilari yaniltmak amaciyla "
                           "kullanilmaktadir."),
            "pii_lead": "Site asagidaki kisisel verileri toplamaktadir:",
            "conclusion": ("Bu bulgulara dayanarak soz konusu alan adinin "
                           "oltalama ve kimlik bilgisi hirsizligi amaciyla "
                           "kullanildigi degerlendirilmektedir."),
        },
    },
    "fraud": {
        "label": "Fraud / scam site",
        "en": {
            "subject": "Fraud Abuse Report - {domain} (Fraudulent Website)",
            "type": "Fraud / Scam",
            "intro": ("I would like to report the domain {domain} for "
                      "fraudulent activity."),
            "desc_brand": ("The reported website falsely presents itself as "
                           "being operated by or affiliated with {brand} in "
                           "order to defraud visitors."),
            "desc_plain": ("The reported website is operated as a fraudulent "
                           "service designed to obtain money or personal data "
                           "from visitors under false pretences."),
            "pii_lead": ("The website collects sensitive personal information "
                         "including:"),
            "conclusion": ("Based on these findings, I believe this domain is "
                           "being used to defraud users and to obtain money "
                           "or personal data under false pretences."),
        },
        "tr": {
            "subject": "Dolandiricilik Ihbari - {domain}",
            "type": "Dolandiricilik / Sahtecilik",
            "intro": ("{domain} alan adinin dolandiricilik amaciyla "
                      "kullanildigini bildirmek isterim."),
            "desc_brand": ("Soz konusu web sitesi, {brand} tarafindan "
                           "isletildigi ya da onunla bagli oldugu izlenimi "
                           "vererek ziyaretcileri dolandirmaktadir."),
            "desc_plain": ("Soz konusu web sitesi, ziyaretcilerden haksiz "
                           "sekilde para veya kisisel veri elde etmek uzere "
                           "sahte bir hizmet olarak isletilmektedir."),
            "pii_lead": "Site asagidaki kisisel verileri toplamaktadir:",
            "conclusion": ("Bu bulgulara dayanarak soz konusu alan adinin "
                           "dolandiricilik ve haksiz kazanc amaciyla "
                           "kullanildigi degerlendirilmektedir."),
        },
    },
    "malware": {
        "label": "Malware distribution",
        "en": {
            "subject": "Malware Abuse Report - {domain} (Malware Distribution)",
            "type": "Malware Distribution",
            "intro": ("I would like to report the domain {domain} for "
                      "distributing malicious software."),
            "desc_brand": ("The reported website distributes malicious files "
                           "to visitors while impersonating the legitimate "
                           "{brand} service."),
            "desc_plain": ("The reported website distributes malicious files "
                           "to visitors."),
            "pii_lead": ("The website also collects sensitive personal "
                         "information including:"),
            "conclusion": ("Based on these findings, I believe this domain is "
                           "being used to distribute malicious software."),
        },
        "tr": {
            "subject": "Zararli Yazilim Dagitimi Ihbari - {domain}",
            "type": "Zararli Yazilim Dagitimi",
            "intro": ("{domain} alan adinin zararli yazilim dagitimi amaciyla "
                      "kullanildigini bildirmek isterim."),
            "desc_brand": ("Soz konusu web sitesi, mesru {brand} hizmetini "
                           "taklit ederek ziyaretcilere zararli dosyalar "
                           "dagitmaktadir."),
            "desc_plain": ("Soz konusu web sitesi ziyaretcilere zararli "
                           "dosyalar dagitmaktadir."),
            "pii_lead": "Site ayrica asagidaki kisisel verileri toplamaktadir:",
            "conclusion": ("Bu bulgulara dayanarak soz konusu alan adinin "
                           "zararli yazilim dagitimi amaciyla kullanildigi "
                           "degerlendirilmektedir."),
        },
    },
}

DEFAULT_CATEGORY = "phishing"


def _text(category: str, lang: str) -> dict:
    return CATEGORIES.get(category, CATEGORIES[DEFAULT_CATEGORY])[lang]


def _pii_lines(pii: list[str]) -> list[str]:
    return [f"* {item}" for item in pii if item.strip()]


def _url(recon: Recon) -> str:
    return recon.url or f"https://{recon.domain}"


# --------------------------------------------------------------------- Konu
def subject_en(recon: Recon, category: str = DEFAULT_CATEGORY) -> str:
    return _text(category, "en")["subject"].format(domain=recon.domain)


def subject_tr(recon: Recon, category: str = DEFAULT_CATEGORY) -> str:
    return _text(category, "tr")["subject"].format(domain=recon.domain)


# --------------------------------------------------------------- Ingilizce
def body_en(recon: Recon, *, category: str = DEFAULT_CATEGORY,
            brand: str = "", legit_url: str = "",
            pii: list[str] | None = None, reporter: str = "",
            org: str = "") -> str:
    t = _text(category, "en")
    pii = pii or []
    lines: list[str] = []
    add = lines.append

    add("Dear Abuse Team,")
    add("")
    add(t["intro"].format(domain=recon.domain))
    add("")
    add("Abuse Type:")
    add(t["type"])
    add("")
    add("Abusive Domain")
    add(recon.domain)
    add("")
    add("Abusive URL")
    add(_url(recon))
    add("")
    add("Description")
    add(t["desc_brand"].format(brand=brand) if brand else t["desc_plain"])

    if pii:
        add("")
        add(t["pii_lead"])
        lines.extend(_pii_lines(pii))

    add("")
    add("Legitimate Target")
    add(legit_url or "Could not be verified.")

    add("")
    add("Evidence Included")
    add("* WHOIS/RDAP record")
    add("* DNS records")
    if recon.hosting:
        add("* Hosting / ASN attribution")

    add("")
    add(t["conclusion"])
    add("")
    add("I kindly request that you investigate this domain and take the "
        "appropriate action in accordance with your Abuse Policy.")
    add("")
    add("If further technical evidence is required, I would be happy to "
        "provide additional information.")
    add("")
    add("Thank you for your time and assistance.")
    add("")
    add("Best regards,")
    add("")
    add(reporter)
    if org:
        add(org)
    return "\n".join(lines)


# ------------------------------------------------------------------ Turkce
def body_tr(recon: Recon, *, category: str = DEFAULT_CATEGORY,
            brand: str = "", legit_url: str = "",
            pii: list[str] | None = None, reporter: str = "",
            org: str = "") -> str:
    t = _text(category, "tr")
    pii = pii or []
    lines: list[str] = []
    add = lines.append

    add("Ilgili birime,")
    add("")
    add(t["intro"].format(domain=recon.domain))
    add("")
    add("Ihlal Turu")
    add(t["type"])
    add("")
    add("Zararli Alan Adi")
    add(recon.domain)
    add("")
    add("Zararli URL")
    add(_url(recon))
    add("")
    add("Aciklama")
    add(t["desc_brand"].format(brand=brand) if brand else t["desc_plain"])

    if pii:
        add("")
        add(t["pii_lead"])
        lines.extend(_pii_lines(pii))

    add("")
    add("Taklit Edilen Mesru Adres")
    add(legit_url or "Dogrulanamadi.")

    add("")
    add("Teknik Bilgiler")
    if recon.ips:
        add(f"IP: {', '.join(recon.ips[:3])}")
    if recon.nameservers:
        add(f"Nameserver: {', '.join(recon.nameservers[:3])}")
    if recon.registrar:
        add(f"Registrar: {recon.registrar}")
    if recon.hosting:
        add(f"Hosting: {recon.hosting}")

    add("")
    add(t["conclusion"])
    add("")
    add("Alan adinin incelenerek ilgili mevzuat cercevesinde erisime "
        "kapatilmasini talep ederim.")
    add("")
    add("Saygilarimla,")
    add("")
    add(reporter)
    if org:
        add(org)
    return "\n".join(lines)


# ------------------------------------------------------------------ mailto
def mailto(to: str, subject: str, body: str) -> str:
    """RFC 6068 mailto baglantisi."""
    return (f"mailto:{quote(to)}"
            f"?subject={quote(subject)}"
            f"&body={quote(body)}")
