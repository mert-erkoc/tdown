#!/usr/bin/env python3
"""TDown - phishing takedown helper.

    streamlit run app.py

Enter a domain, run recon, then use the three buttons.
Nothing is ever sent automatically - you press Send yourself.
"""
from __future__ import annotations

import os
from pathlib import Path

import streamlit as st

from tdown import cfform, report
from tdown.recon import run as run_recon

st.set_page_config(page_title="TDown", page_icon="🛡️", layout="centered")


# ------------------------------------------------------------------ identity
def load_env() -> dict[str, str]:
    """Reads .env without an extra dependency."""
    values: dict[str, str] = {}
    path = Path(__file__).parent / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip().strip('"').strip("'")
    for key in ("REPORTER_NAME", "REPORTER_ORG", "REPORTER_EMAIL",
                "REPORTER_TITLE", "REPORTER_PHONE"):
        values.setdefault(key, os.getenv(key, ""))
    return values


ENV = load_env()


def link_button(label: str, url: str, key: str) -> None:
    """A mailto button. st.link_button keeps the whole body intact."""
    st.link_button(label, url, use_container_width=True)


# ---------------------------------------------------------------------- form
st.title("🛡️ TDown")

# Domain + recon tek bir form: Enter ile de calisir ve deger kaybolmaz.
with st.form("recon_form"):
    domain_input = st.text_input("Domain", placeholder="suspect-domain.com")
    scan = st.form_submit_button("Run recon", type="primary",
                                 use_container_width=True)

if scan:
    if not domain_input.strip():
        st.warning("Enter a domain first.")
    else:
        with st.spinner("Investigating..."):
            try:
                st.session_state["recon"] = run_recon(domain_input)
                st.session_state.pop("cf_result", None)
            except ValueError as exc:
                st.error(str(exc))
                st.session_state.pop("recon", None)

recon = st.session_state.get("recon")

if recon:
    # ------------------------------------------------------------- recon out
    st.divider()
    c1, c2, c3 = st.columns(3)
    c1.metric("IP", recon.ips[0] if recon.ips else "-")
    c2.metric("Hosting", (recon.hosting or "-")[:18])
    c3.metric("Cloudflare", "YES" if recon.behind_cloudflare else "no")

    st.write(
        f"**Registrar:** {recon.registrar or '-'}  \n"
        f"**Registered:** {recon.created or '-'}  \n"
        f"**Nameservers:** {', '.join(recon.nameservers[:3]) or '-'}  \n"
        f"**HTTP:** {recon.http_status or '-'} {recon.page_title or ''}"
    )

    abuse_email = st.text_input(
        "Abuse contact",
        value=recon.abuse_email or "",
        help="Found from RDAP. Edit it if you know a better address.",
    )

    category = st.selectbox(
        "Report type",
        list(report.CATEGORIES),
        format_func=lambda k: report.CATEGORIES[k]["label"],
        help="Changes the subject, the abuse type and the wording of the "
             "report. All three go to Cloudflare's Phishing & Malware form - "
             "it has no separate fraud category.",
    )

    col_brand, col_legit = st.columns(2)
    brand = col_brand.text_input("Impersonated brand",
                                 placeholder="Example Bank")
    legit_url = col_legit.text_input("Legitimate URL",
                                     placeholder="https://www.example.com")
    pii_raw = st.text_input(
        "PII fields seen on the page (comma separated)",
        placeholder="Full name, National ID, Card number, CVV",
        help="Leave empty if you did not see any - the paragraph is then "
             "dropped from the report instead of being invented.",
    )

    for err in recon.errors:
        st.warning(err)

    # ---------------------------------------------------------- report texts
    pii = [p.strip() for p in pii_raw.split(",") if p.strip()]
    common = {
        "category": category,
        "brand": brand.strip(),
        "legit_url": legit_url.strip(),
        "pii": pii,
        "reporter": ENV["REPORTER_NAME"],
        "org": ENV["REPORTER_ORG"],
    }
    subject_en = report.subject_en(recon, category)
    body_en = report.body_en(recon, **common)
    subject_tr = report.subject_tr(recon, category)
    body_tr = report.body_tr(recon, **common)

    # --------------------------------------------------------------- buttons
    st.divider()
    b1, b2, b3 = st.columns(3)

    with b1:
        if st.button("1 · Cloudflare form", use_container_width=True,
                     disabled=not recon.behind_cloudflare):
            with st.spinner("Opening and filling the form..."):
                ok, message = cfform.fill({
                    "reporter": ENV["REPORTER_NAME"],
                    "email": ENV["REPORTER_EMAIL"],
                    "title": ENV["REPORTER_TITLE"],
                    "org": ENV["REPORTER_ORG"],
                    "phone": ENV["REPORTER_PHONE"],
                    "url": recon.url,
                    "body": body_en,
                    "legit": legit_url.strip() or brand.strip(),
                })
            st.session_state["cf_result"] = (ok, message)
        if not recon.behind_cloudflare:
            st.caption("Not behind Cloudflare.")

    with b2:
        link_button("2 · Abuse contact mail",
                    report.mailto(abuse_email or "", subject_en, body_en),
                    "abuse")

    with b3:
        link_button("3 · USOM ihbar",
                    report.mailto(report.USOM_EMAIL, subject_tr, body_tr),
                    "usom")

    result = st.session_state.get("cf_result")
    if result:
        ok, message = result
        (st.success if ok else st.error)(message)
        if ok:
            st.info("Still to do yourself:\n"
                    + "\n".join(f"- {s}" for s in cfform.MANUAL_STEPS))

    # --------------------------------------------------------------- preview
    # st.code her blogun sag ustune bir kopyala dugmesi koyar. Webmail
    # (Mailbux, Gmail vb.) kullanirken mailto: yerine buradan kopyalayip
    # yapistirmak en guvenlisi -- isletim sisteminin varsayilan posta
    # uygulamasina hic dokunmaz.
    def show_mail(title: str, to: str, subject: str, body: str) -> None:
        with st.expander(title):
            st.caption("To")
            st.code(to, language=None)
            st.caption("Subject")
            st.code(subject, language=None)
            st.caption("Body")
            st.code(body, language=None)

    show_mail("Abuse mail (English) - copy & paste",
              abuse_email or "-", subject_en, body_en)
    show_mail("USOM ihbari (Turkce) - kopyala & yapistir",
              report.USOM_EMAIL, subject_tr, body_tr)
