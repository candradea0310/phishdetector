import importlib.util
import json
from pathlib import Path

import pytest

from phishdetector import analyze_email, analyze_url

ROOT = Path(__file__).parent.parent
spec = importlib.util.spec_from_file_location("puente", ROOT / "web" / "puente.py")
puente = importlib.util.module_from_spec(spec)
spec.loader.exec_module(puente)


@pytest.mark.parametrize("url", ["http://paypa1.com/login", "https://www.viabcp.com/", "http://google.com@evil.tk"])
def test_web_gives_same_score_as_cli(url):
    data = json.loads(puente.analyze_text(url))
    assert data["score"] == analyze_url(url).score
    assert data["level"] == analyze_url(url).level


def test_web_email_gives_same_score_as_cli():
    path = ROOT / "samples" / "phishing_paypal.eml"
    assert json.loads(puente.analyze_eml(path))["score"] == analyze_email(path).score


def test_finds_links_inside_a_message():
    text = "BCP: entra a https://viabcp-seguro.com/verificar, o a www.viabcp.com."
    assert puente.find_links(text) == ["https://viabcp-seguro.com/verificar", "www.viabcp.com"]
    data = json.loads(puente.analyze_text(text))
    assert data["target"] == "https://viabcp-seguro.com/verificar"
    assert len(data["links"]) == 2


@pytest.mark.parametrize("text", ["", "   ", "hola, nos vemos mañana"])
def test_text_without_links(text):
    assert json.loads(puente.analyze_text(text)) is None


@pytest.mark.parametrize("url, before, domain, after", [
    ("https://www.paypal.com.seguro.xyz/login", "https://www.paypal.com.", "seguro.xyz", "/login"),
    ("http://google.com@Evil.tk/google.com", "http://google.com@", "Evil.tk", "/google.com"),
    ("http://192.168.10.5:80/a", "http://", "192.168.10.5", ":80/a"),
    ("paypa1.com", "", "paypa1.com", ""),
    ("http://", "http://", "", ""),
    ("http://[mal", "http://[mal", "", ""),
])
def test_split_url(url, before, domain, after):
    parts = puente.split_url(url)
    assert (parts["before"], parts["domain"], parts["after"]) == (before, domain, after)


@pytest.mark.parametrize("text, expected", [
    ("ejemplo.com", ["ejemplo.com"]),
    ("//ejemplo.com/a", ["ejemplo.com/a"]),
    ("<https://interbanc.pe>", ["https://interbanc.pe"]),
    ("hxxps://paypa1[.]com/login", ["https://paypa1.com/login"]),
    ("entra a viabcp-seguro.com/verificar ya", ["viabcp-seguro.com/verificar"]),
    ("mira bit.ly/abc. gracias", ["bit.ly/abc"]),
    ("https://a.com https://b.com", ["https://a.com", "https://b.com"]),
    ("hola", []),
    ("usuario@gmail.com", []),
    ("escribe a usuario@gmail.com por favor", []),
    ("ya llegue.Como estas", []),
])
def test_finds_any_kind_of_link(text, expected):
    assert puente.find_links(text) == expected


def test_clean_link_says_what_was_checked():
    data = json.loads(puente.analyze_text("https://ejemplo.com"))
    assert data["findings"] == []
    assert len(data["passed"]) == len(puente.CHECKS)
    assert data["host"] == "ejemplo.com"


@pytest.mark.parametrize("url, missing", [
    ("http://ejemplo.com", "Usa HTTPS"),
    ("https://1.2.3.4", "Usa un nombre de dominio y no una IP"),
    ("https://a.com@b.com", "No esconde el destino con una @"),
    ("https://xn--pple-43d.com", "No usa letras de otro alfabeto"),
    ("https://paypa1.com", "No imita a ninguna marca de la lista"),
    ("https://viabcp-x.com", "No imita a ninguna marca de la lista"),
    ("https://a.xyz", "Su terminación no es de las más usadas en phishing"),
    ("https://bit.ly/a", "No es un enlace acortado"),
    ("https://a.com/?u=https://b.com", "No lleva otro enlace escondido dentro"),
])
def test_failed_check_is_not_listed_as_ok(url, missing):
    assert missing not in json.loads(puente.analyze_text(url))["passed"]


def test_no_lookup_for_private_hosts():
    assert puente.host_for_lookup("http://localhost:3000") == ""
    assert puente.host_for_lookup("http://192.168.1.1") == ""
