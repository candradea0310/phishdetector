import pytest

from phishdetector.url_analyzer import (
    analyze_url,
    get_registered_domain,
    is_ip_address,
    levenshtein,
    replace_homoglyphs,
)


def titles(report):
    return " | ".join(f.title for f in report.findings)


# funciones auxiliares

@pytest.mark.parametrize("host, expected", [
    ("www.google.com", "google.com"),
    ("e-menu.sunat.gob.pe", "sunat.gob.pe"),
    ("www.paypal.com.seguro.xyz", "seguro.xyz"),
    ("bbc.co.uk", "bbc.co.uk"),
])
def test_get_registered_domain(host, expected):
    assert get_registered_domain(host) == expected


def test_levenshtein():
    assert levenshtein("paypal", "paypal") == 0
    assert levenshtein("paypal", "paypai") == 1
    assert levenshtein("google", "gooogle") == 1
    assert levenshtein("", "abc") == 3


def test_replace_homoglyphs():
    assert replace_homoglyphs("paypa1") == "paypal"
    assert replace_homoglyphs("g00gle") == "google"
    assert replace_homoglyphs("rnicrosoft") == "microsoft"


def test_is_ip_address():
    assert is_ip_address("192.168.1.1")
    assert is_ip_address("::1")
    assert not is_ip_address("google.com")


# urls legítimas: no deberían dar riesgo

@pytest.mark.parametrize("url", [
    "https://www.google.com",
    "https://github.com/settings/keys",
    "https://www.viabcp.com/",
    "https://e-menu.sunat.gob.pe",
])
def test_legit_urls_are_low_risk(url):
    report = analyze_url(url)
    assert report.level == "BAJO", titles(report)
    assert report.score == 0


# indicadores individuales

def test_ip_address_url():
    report = analyze_url("http://192.168.10.5/login")
    assert "IP en lugar de dominio" in titles(report)


def test_at_symbol_trick():
    report = analyze_url("http://google.com@evil.tk/")
    assert "Símbolo @" in titles(report)
    assert report.level == "ALTO"


def test_punycode():
    report = analyze_url("https://xn--pple-43d.com")
    assert "punycode" in titles(report)


def test_suspicious_tld():
    assert "TLD sospechoso" in titles(analyze_url("https://ofertas.xyz"))


def test_url_shortener():
    assert "Acortador" in titles(analyze_url("https://bit.ly/3abcd"))


def test_non_standard_port():
    assert "Puerto no estándar" in titles(analyze_url("https://ejemplo.com:8443/"))


def test_very_long_url():
    url = "https://ejemplo.com/" + "a" * 120
    assert "muy larga" in titles(analyze_url(url))


def test_homoglyph_lookalike():
    report = analyze_url("https://paypa1.com")
    assert "Imita a 'paypal'" in titles(report)


def test_typosquatting():
    report = analyze_url("https://interbanc.pe")
    assert "parecido a 'interbank'" in titles(report)


def test_brand_in_subdomain():
    report = analyze_url("https://www.paypal.com.verify-account.xyz/login")
    assert "'paypal' en el subdominio" in titles(report)
    assert report.level == "ALTO"


def test_brand_inside_foreign_domain():
    report = analyze_url("https://viabcp-seguro.com/verificar")
    assert "dominio ajeno" in titles(report)


def test_embedded_redirect():
    report = analyze_url("https://ejemplo.com/r?to=https://malo.tk")
    assert "URL dentro de la URL" in titles(report)


def test_url_without_scheme_is_accepted():
    report = analyze_url("paypa1.com")
    assert report.target == "paypa1.com"
    assert "Imita a 'paypal'" in titles(report)


# cualquier dominio, no solo los de marcas

@pytest.mark.parametrize("host, expected", [
    ("www.yahoo.co.jp", "yahoo.co.jp"),
    ("google.com.", "google.com"),
    ("juan.github.io", "juan.github.io"),
    ("a.b.vercel.app", "b.vercel.app"),
    ("t.co", "t.co"),
])
def test_registered_domain_of_other_countries_and_hosting(host, expected):
    assert get_registered_domain(host) == expected


@pytest.mark.parametrize("url", [
    "https://juan.github.io/proyecto/",
    "https://www.google.com.pe/search?q=hola",
    "https://www.amazon.es/dp/B0",
    "https://login.microsoftonline.com/common/oauth2/authorize",
    "https://es.wikipedia.org/wiki/Phishing",
    "https://www.yahoo.co.jp",
])
def test_common_sites_are_not_flagged(url):
    report = analyze_url(url)
    assert report.score == 0, titles(report)


def test_brand_on_shared_hosting():
    report = analyze_url("https://paypal-login.github.io")
    assert "'paypal' dentro de un dominio ajeno" in titles(report)
    assert "github" not in titles(report)


def test_missing_scheme_is_not_reported_as_http():
    assert analyze_url("ejemplo.com").score == 0
    assert "Sin HTTPS" in titles(analyze_url("http://ejemplo.com"))
