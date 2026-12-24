# analisis de URLs (solo mira el texto, no abre el link)

import ipaddress
import re
from urllib.parse import urlsplit

from .data import (
    HOSTING_SUFFIXES,
    HOMOGLYPHS,
    KNOWN_BRANDS,
    MULTI_LEVEL_SUFFIXES,
    SECOND_LEVEL_LABELS,
    SUSPICIOUS_TLDS,
    SUSPICIOUS_WORDS,
    URL_SHORTENERS,
)
from .scoring import Report

LONG_URL = 75
VERY_LONG_URL = 100
MAX_SUBDOMAIN_DOTS = 3


def normalize_url(url):
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def get_registered_domain(host):
    # www.google.com -> google.com
    # paypal.com.seguro.xyz -> seguro.xyz (el dominio real)
    # juan.github.io -> juan.github.io (github.io es de todos)
    parts = host.rstrip(".").split(".")
    last_two = ".".join(parts[-2:])
    country_suffix = len(parts[-1]) == 2 and len(parts) >= 2 and parts[-2] in SECOND_LEVEL_LABELS
    if len(parts) >= 3 and (last_two in MULTI_LEVEL_SUFFIXES or last_two in HOSTING_SUFFIXES or country_suffix):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def get_domain_label(registered_domain):
    return registered_domain.split(".")[0]


def is_ip_address(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def levenshtein(a, b):
    # distancia de edicion, ej: paypal vs paypai = 1
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + cost,
            ))
        previous = current
    return previous[-1]


def replace_homoglyphs(text):
    text = text.replace("rn", "m").replace("vv", "w")
    return "".join(HOMOGLYPHS.get(char, char) for char in text)


def is_official_domain(registered_domain):
    return any(registered_domain in domains for domains in KNOWN_BRANDS.values())


def max_distance_for(brand):
    return 1 if len(brand) <= 6 else 2


def analyze_url(url):
    report = Report(target=url, kind="url")
    full_url = normalize_url(url)

    try:
        parts = urlsplit(full_url)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        report.add(40, "URL malformada", "La URL no se puede interpretar; puede estar ofuscada a propósito.")
        return report

    if not host:
        report.add(40, "Sin dominio", "No se encontró un dominio válido en la URL.")
        return report

    _check_host_type(report, host)
    _check_at_symbol(report, parts)
    _check_punycode(report, host)
    # si pegaron "ejemplo.com" sin http no se sabe si usa HTTPS
    scheme = parts.scheme if "://" in url.split("?")[0] else ""
    _check_scheme_and_port(report, scheme, port)
    _check_length(report, full_url)

    if not is_ip_address(host):
        registered = get_registered_domain(host)
        check_tld(report, registered)
        _check_subdomains(report, host)
        _check_hyphens(report, registered)
        _check_shortener(report, registered)
        check_lookalike(report, registered)
        _check_brand_misuse(report, host, registered, parts.path)

    # el login de un dominio oficial es normal
    if is_ip_address(host) or not is_official_domain(get_registered_domain(host)):
        _check_suspicious_words(report, host, parts.path, parts.query)
    _check_embedded_url(report, parts.path, parts.query)

    return report


def _check_host_type(report, host):
    if is_ip_address(host):
        report.add(30, "IP en lugar de dominio",
                   f"Apunta directo a la IP {host}, normalmente se usa un dominio.")


def _check_at_symbol(report, parts):
    # http://google.com@evil.com en realidad va a evil.com
    if "@" in parts.netloc:
        fake, real = parts.netloc.rsplit("@", 1)
        report.add(35, "Símbolo @ en la URL",
                   f"Lo que va antes del @ ('{fake}') se ignora, en realidad va a '{real}'.")


def _check_punycode(report, host):
    if any(label.startswith("xn--") for label in host.split(".")):
        try:
            shown = host.encode("ascii").decode("idna")
        except UnicodeError:
            shown = host
        report.add(25, "Dominio punycode (xn--)",
                   f"Se ve como '{shown}' (puede tener letras de otro alfabeto).")
    elif not host.isascii():
        report.add(20, "Caracteres no ASCII en el dominio",
                   "Posible ataque homográfico.")


def _check_scheme_and_port(report, scheme, port):
    if scheme == "http":
        report.add(5, "Sin HTTPS",
                   "No va cifrado (igual HTTPS no significa que sea seguro).")
    if port and port not in (80, 443):
        report.add(10, f"Puerto no estándar ({port})",
                   "Lo normal es 80 o 443.")


def _check_length(report, full_url):
    length = len(full_url)
    if length > VERY_LONG_URL:
        report.add(10, f"URL muy larga ({length} caracteres)",
                   "Puede estar escondiendo el dominio real.")
    elif length > LONG_URL:
        report.add(5, f"URL larga ({length} caracteres)",
                   "Más larga de lo normal.")


def check_tld(report, registered):
    tld = registered.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        report.add(10, f"TLD sospechoso (.{tld})",
                   f".{tld} es barato y se usa bastante en phishing.")


def _check_subdomains(report, host):
    dots = host.count(".")
    if dots > MAX_SUBDOMAIN_DOTS:
        report.add(10, f"Demasiados subdominios ({dots} puntos)",
                   "Ej: login.banco.com.seguro.xyz")


def _check_hyphens(report, registered):
    label = get_domain_label(registered)
    if "-" in label and not label.startswith("xn--"):
        report.add(5, "Guiones en el dominio",
                   "Ej: seguridad-cuenta-banco.com")


def _check_shortener(report, registered):
    if registered in URL_SHORTENERS:
        report.add(15, "Acortador de URL",
                   f"{registered} esconde el destino real.")


def check_lookalike(report, registered):
    if is_official_domain(registered):
        return

    label = get_domain_label(registered)
    cleaned = replace_homoglyphs(label)

    for brand, official_domains in KNOWN_BRANDS.items():
        if label == brand:
            report.add(30, f"Marca '{brand}' con dominio no oficial",
                       f"Se llama como la marca, pero el dominio oficial es "
                       f"{', '.join(official_domains)}, no {registered}.")
            return
        if cleaned == brand:
            report.add(45, f"Imita a '{brand}' con caracteres parecidos",
                       f"'{label}' se lee como '{brand}' (homoglifos). El dominio real es {', '.join(official_domains)}.")
            return
        if len(brand) >= 5 and 0 < levenshtein(label, brand) <= max_distance_for(brand):
            report.add(35, f"Dominio parecido a '{brand}' (typosquatting)",
                       f"'{label}' se diferencia de '{brand}' por muy pocas letras. "
                       f"El dominio real es {', '.join(official_domains)}.")
            return
        if len(brand) >= 5 and brand in cleaned and brand not in label:
            # paypa1-seguridad
            report.add(35, f"Imita a '{brand}' con caracteres parecidos",
                       f"'{label}' contiene '{brand}' escrito con números/símbolos en vez de "
                       f"letras. El dominio real es {', '.join(official_domains)}.")
            return


def _check_brand_misuse(report, host, registered, path):
    if is_official_domain(registered):
        return

    label = get_domain_label(registered)
    subdomains = host[: -len(registered)]

    for brand in KNOWN_BRANDS:
        if label == brand or len(brand) < 4:
            continue  # eso ya lo ve check_lookalike
        if brand in subdomains:
            report.add(25, f"'{brand}' en el subdominio",
                       f"Parece de {brand} pero el dominio real es {registered}.")
            return
        if brand in label:
            report.add(30, f"'{brand}' dentro de un dominio ajeno",
                       f"'{registered}' contiene el nombre '{brand}' pero no es un dominio oficial de la marca.")
            return
        if brand in path.lower():
            report.add(10, f"'{brand}' en la ruta",
                       f"La ruta menciona '{brand}' pero el sitio es '{registered}'.")
            return


def _check_suspicious_words(report, host, path, query):
    text = f"{host} {path} {query}".lower()
    words = sorted(w for w in SUSPICIOUS_WORDS if w in text)
    if words:
        points = min(5 * len(words), 15)
        report.add(points, "Palabras típicas de phishing",
                   f"La URL contiene: {', '.join(words)}")


def _check_embedded_url(report, path, query):
    if re.search(r"(https?://|https?%3a%2f%2f|www\.)", f"{path}?{query}", re.IGNORECASE):
        report.add(10, "URL dentro de la URL",
                   "Puede ser una redirección.")
