# conecta la web con phishdetector (corre dentro del navegador con Pyodide)

import json
import re
from urllib.parse import urlsplit

from phishdetector.data import SUSPICIOUS_TLDS
from phishdetector.email_analyzer import analyze_email
from phishdetector.url_analyzer import (
    analyze_url,
    get_registered_domain,
    is_ip_address,
    is_official_domain,
    normalize_url,
)

# terminaciones que acepto en medio de un mensaje cuando el link va sin http ni www
BARE_TLDS = SUSPICIOUS_TLDS | {
    "com", "net", "org", "info", "biz", "app", "dev", "io", "me", "ly", "gl", "gd",
    "site", "online", "shop", "store", "live", "club", "vip", "pe", "es", "mx", "ar",
    "co", "cl", "ec", "bo", "uy", "br", "us", "uk", "ru", "cn",
}
LINK_REGEX = re.compile(
    r"(?:https?://|www\.)[^\s\"'<>]+"
    r"|(?<![\w@.-])(?:[\w-]{1,63}\.){1,6}(?-i:" + "|".join(sorted(BARE_TLDS)) + r")(?![\w@-])"
    r"(?::\d+)?(?:[/?#][^\s\"'<>]*)?",
    re.IGNORECASE,
)
EMAIL_REGEX = re.compile(r"(?:mailto:)?[\w.+-]+@[\w.-]+", re.IGNORECASE)
MAX_LINKS = 10

# lo que revisa url_analyzer: (parte del título si lo encuentra, texto si está bien)
CHECKS = [
    ("IP en lugar", "Usa un nombre de dominio y no una IP"),
    ("Símbolo @", "No esconde el destino con una @"),
    ("ASCII|punycode", "No usa letras de otro alfabeto"),
    ("Imita a|parecido a|Marca '|dentro de un dominio|en el subdominio|en la ruta",
     "No imita a ninguna marca de la lista"),
    ("TLD sospechoso", "Su terminación no es de las más usadas en phishing"),
    ("Acortador", "No es un enlace acortado"),
    ("Sin HTTPS", "Usa HTTPS"),
    ("URL dentro", "No lleva otro enlace escondido dentro"),
]


def clean(text):
    # hxxps://malo[.]com es como se comparten links peligrosos sin que se puedan abrir
    text = re.sub(r"\bhxxp", "http", text, flags=re.IGNORECASE)
    return re.sub(r"\[\.\]|\(\.\)", ".", text).strip()


def find_links(text):
    # si pegan un mensaje entero saco sus links; si es una sola palabra, es la URL
    text = clean(text)
    if text and not re.search(r"\s", text):
        link = text.strip("<>\"'").rstrip(".,;")
        link = link[2:] if link.startswith("//") else link
        if EMAIL_REGEX.fullmatch(link) or not re.search(r"[.:]", link):
            return []
        return [link]
    links = [link.rstrip(".,;:!?)]}") for link in LINK_REGEX.findall(text)]
    return list(dict.fromkeys(links))[:MAX_LINKS]


def passed_checks(report):
    titles = " | ".join(f.title for f in report.findings)
    if re.search("malformada|Sin dominio", titles):
        return []
    if not normalize_url(report.target).lower().startswith("https://"):
        titles += " | Sin HTTPS"  # por ejemplo ftp://
    return [ok for pattern, ok in CHECKS if not re.search(pattern, titles)]


def host_for_lookup(url):
    # dominio para buscarlo en servicios externos; vacío si no es público
    try:
        host = (urlsplit(normalize_url(url)).hostname or "").rstrip(".")
        if is_ip_address(host) or "." not in host:
            return ""
        return host.encode("idna").decode("ascii")
    except ValueError:
        return ""


def split_url(url):
    # separa el dominio real del resto para resaltarlo en la página
    try:
        host = urlsplit(normalize_url(url)).hostname or ""
        host = host.rstrip(".")
    except ValueError:
        host = ""
    domain = host if is_ip_address(host) else get_registered_domain(host)
    netloc_end = re.match(r"(?:[a-z][a-z0-9+.-]*://)?[^/?#]*", url, re.IGNORECASE).end()
    start = url.lower().rfind(domain, 0, netloc_end) if domain else -1
    if start < 0:
        return {"before": url, "domain": "", "after": "", "official": False}
    end = start + len(domain)
    return {
        "before": url[:start],
        "domain": url[start:end],
        "after": url[end:],
        "official": is_official_domain(domain),
    }


def report_to_dict(report):
    data = report.to_dict()
    data["findings"].sort(key=lambda f: f["points"], reverse=True)
    return data


def analyze_text(text):
    links = find_links(text)
    if not links:
        return json.dumps(None)
    reports = [analyze_url(link) for link in links]
    worst = max(reports, key=lambda r: r.score)
    data = report_to_dict(worst)
    data["passed"] = passed_checks(worst)
    data["host"] = host_for_lookup(worst.target)
    data["links"] = [{**split_url(r.target), "score": r.score} for r in reports]
    return json.dumps(data)


def analyze_eml(path):
    data = report_to_dict(analyze_email(path))
    data["links"] = data["passed"] = []
    data["host"] = ""
    return json.dumps(data)
