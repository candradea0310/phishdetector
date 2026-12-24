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
