# conecta la web con phishdetector (corre dentro del navegador con Pyodide)

import json
import re
from urllib.parse import urlsplit

from phishdetector.email_analyzer import analyze_email
from phishdetector.url_analyzer import (
    analyze_url,
    get_registered_domain,
    is_ip_address,
    is_official_domain,
    normalize_url,
)

LINK_REGEX = re.compile(r"(?:https?://|www\.)[^\s\"'<>]+", re.IGNORECASE)
MAX_LINKS = 10


def find_links(text):
    # si pegan un mensaje entero saco sus links; si es una sola palabra, es la URL
    text = text.strip()
    if text and not re.search(r"\s", text):
        return [text]
    links = [link.rstrip(".,;:!?)]}") for link in LINK_REGEX.findall(text)]
    return list(dict.fromkeys(links))[:MAX_LINKS]


def split_url(url):
    # separa el dominio real del resto para resaltarlo en la página
    try:
        host = urlsplit(normalize_url(url)).hostname or ""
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
    data["links"] = [{**split_url(r.target), "score": r.score} for r in reports]
    return json.dumps(data)


def analyze_eml(path):
    data = report_to_dict(analyze_email(path))
    data["links"] = []
    return json.dumps(data)
