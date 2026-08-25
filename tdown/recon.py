"""Basit recon: DNS, kayit bilgisi, hosting ve abuse contact."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

import requests

TIMEOUT = 10
UA = "TDown/2.0 (abuse reporting)"

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

CF_NS_SUFFIX = ".ns.cloudflare.com"
CF_IPS_URL = "https://www.cloudflare.com/ips-v4"


@dataclass
class Recon:
    domain: str
    url: str = ""
    ips: list[str] = field(default_factory=list)
    nameservers: list[str] = field(default_factory=list)
    registrar: str | None = None
    created: str | None = None
    hosting: str | None = None
    abuse_emails: list[str] = field(default_factory=list)
    behind_cloudflare: bool = False
    http_status: int | None = None
    page_title: str | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def abuse_email(self) -> str | None:
        return self.abuse_emails[0] if self.abuse_emails else None


def clean_domain(raw: str) -> str:
    """'https://Ornek.COM/giris?x=1' -> 'ornek.com'."""
    if not raw or not raw.strip():
        raise ValueError("Enter a domain.")
    value = raw.strip().lower()
    value = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", value)
    value = value.split("/")[0].split("?")[0].split("#")[0]
    value = value.split("@")[-1]
    if re.search(r":\d+$", value):
        value = value.rsplit(":", 1)[0]
    value = value.rstrip(".")
    try:
        value = value.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        pass
    if not _DOMAIN_RE.match(value):
        raise ValueError(f"'{raw}' is not a valid domain.")
    return value


def _get(url: str, **kw):
    kw.setdefault("timeout", TIMEOUT)
    kw.setdefault("headers", {"User-Agent": UA})
    return requests.get(url, **kw)


def _dns(domain: str, rtype: str) -> list[str]:
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.timeout = 4
    resolver.lifetime = 6
    try:
        answers = resolver.resolve(domain, rtype)
    except Exception:
        # Sistem cozucusu engelliyse genel cozuculere dus.
        try:
            resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
            answers = resolver.resolve(domain, rtype)
        except Exception:
            return []
    return [r.to_text().strip('"').rstrip(".") for r in answers]


def _vcard_email(entity: dict) -> str | None:
    card = entity.get("vcardArray")
    if isinstance(card, list) and len(card) > 1:
        for item in card[1]:
            if isinstance(item, list) and item and item[0] == "email":
                value = str(item[-1]).strip().lower()
                if _EMAIL_RE.fullmatch(value):
                    return value
    return None


def _abuse_from_entities(entities, out: list[str]) -> None:
    for entity in entities or []:
        roles = [str(r).lower() for r in entity.get("roles") or []]
        if "abuse" in roles:
            email = _vcard_email(entity)
            if email and email not in out:
                out.append(email)
        _abuse_from_entities(entity.get("entities"), out)


def _rdap_domain(recon: Recon) -> None:
    try:
        resp = _get(f"https://rdap.org/domain/{recon.domain}",
                    headers={"Accept": "application/rdap+json", "User-Agent": UA})
        if resp.status_code != 200:
            return
        data = resp.json()
    except Exception:
        return

    for event in data.get("events") or []:
        if str(event.get("eventAction", "")).lower() == "registration":
            recon.created = str(event.get("eventDate", ""))[:10]

    for entity in data.get("entities") or []:
        roles = [str(r).lower() for r in entity.get("roles") or []]
        if "registrar" in roles:
            card = entity.get("vcardArray")
            if isinstance(card, list) and len(card) > 1:
                for item in card[1]:
                    if isinstance(item, list) and item and item[0] == "fn":
                        recon.registrar = str(item[-1])
            break

    if not recon.nameservers:
        recon.nameservers = [
            str(ns.get("ldhName", "")).lower().rstrip(".")
            for ns in data.get("nameservers") or [] if ns.get("ldhName")
        ]
    _abuse_from_entities(data.get("entities"), recon.abuse_emails)


def _rdap_ip(recon: Recon) -> None:
    if not recon.ips:
        return
    try:
        resp = _get(f"https://rdap.org/ip/{recon.ips[0]}",
                    headers={"Accept": "application/rdap+json", "User-Agent": UA})
        if resp.status_code != 200:
            return
        data = resp.json()
    except Exception:
        return
    recon.hosting = data.get("name")
    _abuse_from_entities(data.get("entities"), recon.abuse_emails)


def _cloudflare_ranges() -> list[str]:
    try:
        resp = _get(CF_IPS_URL)
        if resp.status_code == 200:
            return [ln.strip() for ln in resp.text.splitlines() if ln.strip()]
    except Exception:
        pass
    return ["104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15",
            "108.162.192.0/18", "141.101.64.0/18", "173.245.48.0/20"]


def _check_cloudflare(recon: Recon) -> None:
    if any(ns.endswith(CF_NS_SUFFIX) for ns in recon.nameservers):
        recon.behind_cloudflare = True
        return
    ranges = _cloudflare_ranges()
    for ip in recon.ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        for cidr in ranges:
            try:
                if addr in ipaddress.ip_network(cidr, strict=False):
                    recon.behind_cloudflare = True
                    return
            except ValueError:
                continue


def _probe_http(recon: Recon) -> None:
    for scheme in ("https", "http"):
        try:
            resp = _get(f"{scheme}://{recon.domain}", verify=False,
                        allow_redirects=True)
        except Exception:
            continue
        recon.url = resp.url
        recon.http_status = resp.status_code
        headers = {k.lower(): v for k, v in resp.headers.items()}
        if "cf-ray" in headers or "cloudflare" in (headers.get("server") or "").lower():
            recon.behind_cloudflare = True
        match = re.search(r"<title[^>]*>(.*?)</title>", resp.text[:20000],
                          re.I | re.S)
        if match:
            recon.page_title = " ".join(match.group(1).split())[:120]
        return


def run(raw_domain: str) -> Recon:
    """Tum recon adimlarini calistirir. Hicbir adim digerini dusurmez."""
    recon = Recon(domain=clean_domain(raw_domain))
    recon.url = f"https://{recon.domain}"

    recon.ips = _dns(recon.domain, "A")
    recon.nameservers = _dns(recon.domain, "NS")
    if not recon.ips:
        recon.errors.append("No A record resolved.")

    _rdap_domain(recon)
    _rdap_ip(recon)
    _probe_http(recon)
    _check_cloudflare(recon)

    if not recon.abuse_emails:
        recon.errors.append("No abuse contact found - enter one manually.")
    return recon
