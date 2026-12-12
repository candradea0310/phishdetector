from pathlib import Path

from phishdetector.email_analyzer import analyze_email, domain_of

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def titles(report):
    return " | ".join(f.title for f in report.findings)


def write_eml(tmp_path, headers, body="Hola"):
    path = tmp_path / "test.eml"
    path.write_text(headers.strip() + "\n\n" + body, encoding="utf-8")
    return path


def test_domain_of():
    assert domain_of("Juan <juan@Empresa.com>") == "empresa.com"
    assert domain_of("sin-correo") == ""


def test_phishing_sample_is_high_risk():
    report = analyze_email(SAMPLES / "phishing_paypal.eml")
    found = titles(report)
    assert report.level == "ALTO"
    assert "DMARC: fail" in found
    assert "Reply-To distinto al From" in found
    assert "Se hace pasar por 'paypal'" in found
    assert "Enlace engañoso" in found
    assert "Adjunto peligroso" in found


def test_legit_sample_is_low_risk():
    report = analyze_email(SAMPLES / "legitimo_github.eml")
    assert report.level == "BAJO", titles(report)
    assert report.score == 0


def test_missing_authentication_adds_risk(tmp_path):
    path = write_eml(tmp_path, """
From: Ana <ana@ejemplo.com>
To: yo@ejemplo.com
Subject: Hola
""")
    report = analyze_email(path)
    assert "SPF: none" in titles(report)
    assert "DKIM: none" in titles(report)


def test_received_spf_fallback(tmp_path):
    path = write_eml(tmp_path, """
Received-SPF: fail (dominio no autoriza a 1.2.3.4)
From: Ana <ana@ejemplo.com>
Subject: Hola
""")
    assert "SPF: fail" in titles(analyze_email(path))


def test_display_name_with_other_email(tmp_path):
    path = write_eml(tmp_path, """
From: "soporte@interbank.pe" <ataque@correo-raro.com>
Subject: Hola
""")
    assert "Nombre visible con otro correo" in titles(analyze_email(path))


def test_urgency_subject(tmp_path):
    path = write_eml(tmp_path, """
From: ana@ejemplo.com
Subject: Acción requerida: su cuenta expira hoy
""")
    assert "urgencia" in titles(analyze_email(path))


def test_urgent_not_matched_inside_urgente(tmp_path):
    path = write_eml(tmp_path, """
From: ana@ejemplo.com
Subject: urgente
""")
    finding = next(f for f in analyze_email(path).findings if "urgencia" in f.title)
    assert "urgent," not in finding.explanation
