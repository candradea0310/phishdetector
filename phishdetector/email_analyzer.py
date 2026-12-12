# analisis de correos .eml (Gmail: Mostrar original -> Descargar original)

import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

from .data import KNOWN_BRANDS, URGENCY_WORDS
from .scoring import Report
from .url_analyzer import (
    analyze_url,
    check_lookalike,
    check_tld,
    get_registered_domain,
    is_official_domain,
)

# pass resta puntos
AUTH_POINTS = {
    "spf": {"pass": -5, "fail": 20, "softfail": 10, "neutral": 5, "none": 5},
    "dkim": {"pass": -5, "fail": 20, "none": 10},
    "dmarc": {"pass": -10, "fail": 25, "none": 5},
}

AUTH_EXPLANATIONS = {
    "spf": "El servidor que envió el correo está autorizado (o no) por el dominio.",
    "dkim": "Firma del dominio que confirma que el correo no fue modificado.",
    "dmarc": "Revisa que SPF/DKIM coincidan con el dominio del From.",
}

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".jar", ".msi",
    ".hta", ".iso", ".img", ".html", ".htm", ".docm", ".xlsm", ".pptm", ".lnk",
}

URL_REGEX = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)
LINK_REGEX = re.compile(r"<a\s[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL)
MAX_URLS_TO_ANALYZE = 10


def load_email(path):
    with open(path, "rb") as file:
        return BytesParser(policy=policy.default).parse(file)


def domain_of(address):
    """'Juan <juan@Empresa.com>' -> 'empresa.com'. Devuelve '' si no hay dominio."""
    _, email_address = parseaddr(address or "")
    if "@" not in email_address:
        return ""
    return email_address.rsplit("@", 1)[1].lower().strip(">")


def parse_auth_results(message):
    # solo uso la primera Authentication-Results (la pone el servidor que recibe),
    # las de abajo las podria haber puesto el atacante
    results = {}
    header = message.get_all("Authentication-Results") or []
    if header:
        first = str(header[0]).lower()
        for mechanism in ("spf", "dkim", "dmarc"):
            match = re.search(rf"\b{mechanism}=(\w+)", first)
            if match:
                results[mechanism] = match.group(1)

    if "spf" not in results and message.get("Received-SPF"):
        results["spf"] = str(message.get("Received-SPF")).strip().split()[0].lower()

    return results


def get_body_parts(message):
    plain, html = [], []
    for part in message.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        content_type = part.get_content_type()
        if content_type not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError):
            continue
        (html if content_type == "text/html" else plain).append(content)
    return "\n".join(plain), "\n".join(html)


def strip_html(text):
    return re.sub(r"<[^>]+>", "", text).strip()


def analyze_email(path):
    message = load_email(path)
    report = Report(target=str(path), kind="email")

    from_header = str(message.get("From", ""))
    from_domain = domain_of(from_header)

    _check_authentication(report, message)
    _check_from_domain(report, from_domain)
    _check_reply_to(report, message, from_domain)
    _check_return_path(report, message, from_domain)
    _check_display_name(report, from_header, from_domain)
    _check_subject(report, str(message.get("Subject", "")))

    plain, html = get_body_parts(message)
    _check_deceptive_links(report, html)
    _check_body_urls(report, plain + "\n" + html)
    _check_attachments(report, message)

    return report


def _check_authentication(report, message):
    results = parse_auth_results(message)
    for mechanism, points_table in AUTH_POINTS.items():
        result = results.get(mechanism, "none")
        # temperror, permerror, etc -> como none
        points = points_table.get(result, points_table["none"])
        name = mechanism.upper()
        if points < 0:
            report.add(points, f"{name}: {result}", AUTH_EXPLANATIONS[mechanism])
        else:
            missing = "" if mechanism in results else " (no se encontró el resultado en las cabeceras)"
            report.add(points, f"{name}: {result}{missing}",
                       f"{AUTH_EXPLANATIONS[mechanism]}")


def _check_from_domain(report, from_domain):
    if not from_domain:
        report.add(15, "From sin dominio válido", "No se pudo leer la dirección del remitente.")
        return
    registered = get_registered_domain(from_domain)
    check_lookalike(report, registered)
    check_tld(report, registered)


def _check_reply_to(report, message, from_domain):
    reply_domain = domain_of(str(message.get("Reply-To", "")))
    if reply_domain and from_domain and \
            get_registered_domain(reply_domain) != get_registered_domain(from_domain):
        report.add(20, "Reply-To distinto al From",
                   f"Viene de {from_domain} pero las respuestas van a {reply_domain}.")


def _check_return_path(report, message, from_domain):
    return_domain = domain_of(str(message.get("Return-Path", "")))
    if return_domain and from_domain and \
            get_registered_domain(return_domain) != get_registered_domain(from_domain):
        report.add(10, "Return-Path distinto al From",
                   f"Return-Path: {return_domain} (pasa en newsletters, pero suma).")


def _check_display_name(report, from_header, from_domain):
    display_name, _ = parseaddr(from_header)
    name = display_name.lower()
    if not name:
        return

    # "soporte@paypal.com" <x@evil.xyz>
    shown = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", name)
    if shown and from_domain and get_registered_domain(shown.group(1)) != get_registered_domain(from_domain):
        report.add(20, "Nombre visible con otro correo",
                   f"El nombre muestra '{shown.group(0)}' pero el correo real viene de '{from_domain}'.")
        return

    # "PayPal" <x@evil.xyz>
    if from_domain and is_official_domain(get_registered_domain(from_domain)):
        return
    for brand, official in KNOWN_BRANDS.items():
        if re.search(rf"\b{re.escape(brand)}\b", name):
            report.add(25, f"Se hace pasar por '{brand}'",
                       f"El nombre visible dice '{display_name}', pero el correo viene de "
                       f"'{from_domain}' y no de {', '.join(official)}.")
            return


def _check_subject(report, subject):
    lowered = subject.lower()
    # \b para que "urgent" no matchee dentro de "urgente"
    words = sorted(w for w in URGENCY_WORDS if re.search(rf"\b{re.escape(w)}\b", lowered))
    if words:
        report.add(10, "Asunto con urgencia o presión",
                   f"El asunto usa: {', '.join(words)}")


def _check_deceptive_links(report, html):
    for href, text in LINK_REGEX.findall(html):
        visible = strip_html(text)
        shown_url = URL_REGEX.search(visible) or re.search(r"\b[\w-]+(\.[\w-]+)+\b", visible)
        if not shown_url or not href.lower().startswith("http"):
            continue
        shown_host = re.sub(r"^https?://", "", shown_url.group(0).lower()).split("/")[0]
        real_host = re.sub(r"^https?://", "", href.lower()).split("/")[0].split("@")[-1]
        if "." in shown_host and get_registered_domain(shown_host) != get_registered_domain(real_host):
            report.add(25, "Enlace engañoso",
                       f"El texto del enlace muestra '{shown_host}', pero en realidad lleva a "
                       f"'{real_host}'.")
            return


def _check_body_urls(report, body):
    urls = list(dict.fromkeys(URL_REGEX.findall(body)))[:MAX_URLS_TO_ANALYZE]
    if not urls:
        return
    url_reports = [analyze_url(u) for u in urls]
    worst = max(url_reports, key=lambda r: r.score)
    if worst.score >= 30:
        top = sorted(worst.findings, key=lambda f: f.points, reverse=True)[:3]
        reasons = "; ".join(f.title for f in top)
        report.add(worst.score // 2, f"Enlace de riesgo {worst.level} en el cuerpo",
                   f"{worst.target} (puntaje {worst.score}/100). Motivos: {reasons}.")


def _check_attachments(report, message):
    for part in message.iter_attachments():
        filename = (part.get_filename() or "").lower()
        if any(filename.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
            report.add(25, f"Adjunto peligroso ({filename})",
                       "Puede ejecutar código o abrir una página falsa.")
