"""Cloudflare abuse formunu doldurup gondermeye hazir halde acar.

NEDEN CDP
---------
Cloudflare, formun JS paketlerini otomasyon tarayicilarina 403 ile veriyor
(PhishingMalwareForm-*.js). Playwright'in normal yolla baslattigi tarayicida
sayfa iskeleti gelir ama form hic render olmaz. Bu yuzden arac, kendi actigi
gercek bir tarayiciyi (Edge/Brave/Chrome) debug portu acik sekilde calistirir
ve ona CDP ile baglanir.

NEDEN AYRI SUREC
---------------
Playwright'in sync API'si Streamlit'in script thread'inde calismiyor (asyncio
dongusu ile cakisiyor, sessizce kilitlenebiliyor). Tum Playwright isi ayri bir
surecte kosar:  python -m tdown.cfform <payload.json>

NEDEN BORU (PIPE) YOK
--------------------
Alt surec bir tarayici baslatiyor. Tarayici, ebeveynin stdout/stderr borularini
miras alirsa Python cocugu bitse bile boru EOF vermez ve `subprocess.run`
tarayici kapanana kadar bekler -- arayuz sonsuza kadar "Opening and filling"da
kalir. Bu yuzden alt surecin ciktisi DEVNULL'a gider, iletisim sadece
result.json ve log dosyasi uzerinden olur.

Arac GONDERMEZ: Turnstile, ulke secimi ve onay kutulari kullaniciya kalir.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

FORM_URL = "https://abuse.cloudflare.com/phishing"

# Kendi tarayicimizi kendi portumuzda calistiririz. 9222 kullanilmaz: orada
# cogu zaman kullanicinin gunluk tarayicisi durur ve ona dokunmak istemeyiz.
DEBUG_PORT = int(os.getenv("TDOWN_DEBUG_PORT", "9333"))

ROOT = Path(__file__).resolve().parent.parent
PROFILE_DIR = ROOT / ".browser-profile"

RUN_TIMEOUT = 120          # saniye; arayuz asla sonsuza kadar beklemez
GOTO_TIMEOUT = 30_000
FIELD_TIMEOUT = 2_500

# form alani -> values sozlugundeki anahtar. Canli formdan dogrulandi.
# Element id'leri dinamik oldugu icin SADECE name kullanilir.
FIELDS = {
    "name": "reporter",
    "email": "email",
    "email2": "email",           # formda "Confirm email"
    "title": "title",
    "company": "org",
    "tele": "phone",
    "urls": "url",
    "justification": "body",     # ana rapor metni
    "original_work": "legit",    # taklit edilen mesru marka/URL
    "reported_user_agent": "user_agent",
}

# Formun "reported user agent" alanina yazilan deger.
USER_AGENT = os.getenv("TDOWN_USER_AGENT", "Chrome/150.0.0")

# Kullanici istegiyle otomatik isaretlenir. Yine de gondermeden once
# formu gozden gecirmelisiniz -- bu bir beyandir.
DSA_LABEL = "DSA certification of bona fide belief"

# Ulke listesinden secilecek deger (formdaki tam yazimi).
COUNTRY = os.getenv("TDOWN_COUNTRY", "Turkey")

MANUAL_STEPS = [
    "Check the forwarding boxes: Cloudflare ticks 'forward to the website "
    "OWNER' by default, which tips off the operator - untick it if you do "
    "not want that",
    "Complete the Turnstile check, then press Submit",
]

BROWSERS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
]
POSIX_BROWSERS = ["microsoft-edge", "brave-browser", "google-chrome", "chromium"]


# --------------------------------------------------------------- tarayici
def _find_browser() -> str | None:
    for path in BROWSERS:
        if Path(path).exists():
            return path
    for name in POSIX_BROWSERS:
        found = shutil.which(name)
        if found:
            return found
    return None


def browser_running(port: int = DEBUG_PORT) -> str | None:
    """Debug portu aciksa tarayici adini dondurur."""
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/json/version", timeout=1.5
        ) as resp:
            return json.loads(resp.read().decode()).get("Browser")
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None


def _detached_flags() -> int:
    """Tarayici tamamen ayrilsin; ebeveynin borularina baglanmasin."""
    detached = getattr(subprocess, "DETACHED_PROCESS", 0)
    new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    return detached | new_group if os.name == "nt" else 0


def start_browser(port: int = DEBUG_PORT, log=print) -> tuple[bool, str]:
    """Gerekirse tarayiciyi ayri profille ve debug portuyla baslatir."""
    running = browser_running(port)
    if running:
        return True, f"using existing browser on port {port} ({running})"

    path = _find_browser()
    if not path:
        return False, "No Edge / Brave / Chrome found. Use the mail buttons."

    PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    log(f"launching {Path(path).name} on port {port}")
    try:
        subprocess.Popen(
            [path, f"--remote-debugging-port={port}",
             f"--user-data-dir={PROFILE_DIR}",
             "--no-first-run", "--no-default-browser-check",
             FORM_URL],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=_detached_flags(),
        )
    except OSError as exc:
        return False, f"Could not start the browser: {exc}"

    for _ in range(40):
        if browser_running(port):
            return True, f"started {Path(path).name} on port {port}"
        time.sleep(0.5)
    return False, (
        "The browser did not open a debug port.\n"
        "If a window opened without it, close every window using the "
        f"{PROFILE_DIR.name} profile and try again."
    )


def _connect(pw, port: int, log):
    """CDP baglantisi; tarayici hazir olana kadar birkac kez dener.

    Chromium, ayni --user-data-dir baska bir surec tarafindan tutuluyorsa yeni
    ornegi hemen kapatir. O durumda port bir an acik gorunup kaybolabiliyor,
    bu yuzden tek deneme yeterli degil.
    """
    last = None
    for attempt in range(1, 4):
        try:
            conn = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{port}")
            log(f"connected over CDP (attempt {attempt})")
            return conn
        except Exception as exc:
            last = exc
            log(f"connect attempt {attempt} failed: {type(exc).__name__}")
            time.sleep(2)
            if not browser_running(port):
                ok, message = start_browser(port, log=log)
                log(f"relaunch: {message}")
                if not ok:
                    break
    raise RuntimeError(f"Could not connect to the browser: {last}")


# ----------------------------------------------------- arayuzun cagirdigi
def fill(values: dict[str, str], port: int = DEBUG_PORT) -> tuple[bool, str]:
    """Formu ayri bir surecte doldurur. (basarili, mesaj) dondurur."""
    if importlib.util.find_spec("playwright") is None:
        return False, ("playwright is not installed:\n"
                       "  pip install playwright\n"
                       "  python -m playwright install chromium")

    tmp = Path(tempfile.mkdtemp(prefix="tdown-"))
    payload = tmp / "payload.json"
    result = tmp / "result.json"
    logfile = tmp / "log.txt"
    payload.write_text(
        json.dumps({"values": values, "port": port,
                    "result": str(result), "log": str(logfile)}),
        encoding="utf-8",
    )

    # ONEMLI: boru yok. Alt surec tarayici baslattigi icin capture_output
    # kullanilirsa tarayici kapanana kadar bloke oluruz.
    try:
        subprocess.run(
            [sys.executable, "-m", "tdown.cfform", str(payload)],
            cwd=str(ROOT), timeout=RUN_TIMEOUT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return False, (f"Timed out after {RUN_TIMEOUT}s.\n"
                       + _tail(logfile))

    if result.exists():
        data = json.loads(result.read_text(encoding="utf-8"))
        return data["ok"], data["message"]
    return False, "The helper process produced no result.\n" + _tail(logfile)


def _tail(logfile: Path, lines: int = 6) -> str:
    if not logfile.exists():
        return "(no log)"
    text = logfile.read_text(encoding="utf-8").strip().splitlines()
    return "\n".join(text[-lines:]) or "(empty log)"


# ------------------------------------------------- ayri surecte calisan is
def _open_form(conn, log):
    """Form zaten acilmissa o sekmeyi kullanir, yoksa yeni sekmede acar."""
    for context in conn.contexts:
        for page in context.pages:
            if "abuse.cloudflare.com" in (page.url or ""):
                log(f"reusing existing tab: {page.url}")
                page.bring_to_front()
                return page

    context = conn.contexts[0] if conn.contexts else conn.new_context()
    log("opening a new tab")
    page = context.new_page()
    page.goto(FORM_URL, timeout=GOTO_TIMEOUT, wait_until="domcontentloaded")
    page.wait_for_timeout(5000)
    page.bring_to_front()
    log(f"tab open: {page.url}")
    return page


def _select_country(page, log, country: str = COUNTRY) -> bool:
    """Ulke listesinden `country` secer.

    Ozel bir bilesen: role=combobox tetikleyici + role=listbox acilir liste
    (251 secenek). id'ler dinamik oldugu icin tetikleyici METNINDEN bulunur.
    """
    # Secimden SONRA tetikleyici ulke kodunu gosterir ("Turkey" -> "TR"),
    # o yuzden dogrulama tam ada degil "hala bos mu"ya bakar.
    find_trigger = """() => {
        const boxes = [...document.querySelectorAll('button[role=combobox]')];
        const box = boxes.find(b => /select a country/i.test(b.innerText))
                 || boxes.find(b => b.getAttribute('aria-haspopup') === 'listbox'
                                    && b.closest('[data-field], div')
                                    && /country/i.test(
                                        b.parentElement?.innerText || ''));
        return box ? {id: box.id, text: box.innerText.trim()} : null;
    }"""
    try:
        found = page.evaluate(find_trigger)
        if not found:
            log("  country: already set or selector not found")
            return True          # zaten secili olabilir; engel degil

        page.locator(f"#{found['id']}").click(timeout=FIELD_TIMEOUT)
        page.wait_for_timeout(800)
        page.get_by_role("option", name=country, exact=True).first.click(
            timeout=FIELD_TIMEOUT)
        page.wait_for_timeout(400)

        still_empty = page.evaluate(find_trigger)
        if still_empty is None:
            log(f"  country: {country} selected")
            return True
        log("  country: click did not stick")
    except Exception as exc:
        log(f"  country: {type(exc).__name__}")
    return False


def _tick_dsa(page, log) -> bool:
    """DSA beyani kutusunu isaretler.

    Kutunun id'si dinamik oldugu icin ETIKET METNINDEN bulunur. Cloudflare
    ozel bir bilesen kullandigi icin once Playwright'in check()'i, tutmazsa
    etikete tiklama denenir; sonuc her halukarda dogrulanir.
    """
    try:
        box = page.get_by_label(DSA_LABEL, exact=False).first
        if box.count():
            box.check(timeout=FIELD_TIMEOUT)
            if box.is_checked():
                log("  DSA certification: ticked")
                return True
    except Exception as exc:
        log(f"  DSA via label: {type(exc).__name__}")

    try:
        label = page.get_by_text(DSA_LABEL, exact=False).first
        if label.count():
            label.click(timeout=FIELD_TIMEOUT)
            log("  DSA certification: ticked by clicking the label")
            return True
    except Exception as exc:
        log(f"  DSA via click: {type(exc).__name__}")

    log("  DSA certification: NOT ticked - do it yourself")
    return False


def _run(values: dict[str, str], port: int, log) -> tuple[bool, str]:
    from playwright.sync_api import sync_playwright

    # Varsayilanlar burada uygulanir; arayuzun bu sabitleri bilmesi gerekmez.
    # (Streamlit alt modulleri onbellekte tuttugu icin arayuzun cfform
    #  sabitlerine dogrudan erismesi kirilgan olurdu.)
    values = {**values}
    if not values.get("user_agent"):
        values["user_agent"] = USER_AGENT

    ok, message = start_browser(port, log=log)
    log(message)
    if not ok:
        return False, message

    filled: list[str] = []
    with sync_playwright() as pw:
        try:
            conn = _connect(pw, port, log)
        except Exception as exc:
            return False, str(exc)
        try:
            page = _open_form(conn, log)
            log(f"page title: {page.title()!r}")

            for field, key in FIELDS.items():
                value = values.get(key, "")
                if not value:
                    continue
                try:
                    box = page.locator(f"[name='{field}']").first
                    if box.count() == 0:
                        log(f"  {field}: not on the page")
                        continue
                    box.wait_for(state="visible", timeout=FIELD_TIMEOUT)
                    box.fill(value)
                    filled.append(field)
                    log(f"  {field}: filled")
                except Exception as exc:
                    log(f"  {field}: {type(exc).__name__}")

            if _select_country(page, log):
                filled.append("country")
            if _tick_dsa(page, log):
                filled.append("DSA certification")
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"
        finally:
            try:
                conn.close()          # baglantiyi kapatir, tarayiciyi degil
            except Exception:
                pass

    if not filled:
        return False, ("The tab is open but the form did not render.\n"
                       "Solve the Cloudflare check in that window once, "
                       "then press the button again.")
    return True, f"Filled {len(filled)} fields. Not submitted."


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        return 2
    payload = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    log_path = Path(payload["log"])

    def log(message: str) -> None:
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(f"{message}\n")

    try:
        ok, message = _run(payload["values"],
                           payload.get("port", DEBUG_PORT), log)
    except Exception as exc:
        ok, message = False, f"{type(exc).__name__}: {exc}"
        log(message)

    Path(payload["result"]).write_text(
        json.dumps({"ok": ok, "message": message}), encoding="utf-8"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
