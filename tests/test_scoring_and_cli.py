import json

from phishdetector.cli import main
from phishdetector.scoring import Report


def test_score_is_capped_between_0_and_100():
    report = Report("x", "url")
    report.add(80, "a", "")
    report.add(80, "b", "")
    assert report.score == 100

    report = Report("x", "url")
    report.add(-20, "bueno", "")
    assert report.score == 0


def test_levels():
    for points, level in [(0, "BAJO"), (25, "MEDIO"), (49, "MEDIO"), (50, "ALTO")]:
        report = Report("x", "url")
        report.add(points, "t", "")
        assert report.level == level


def test_cli_json_output(capsys):
    exit_code = main(["url", "http://google.com@evil.tk/", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["level"] == "ALTO"
    assert exit_code == 1


def test_cli_text_output(capsys):
    exit_code = main(["url", "https://www.google.com", "--no-color"])
    out = capsys.readouterr().out
    assert "0/100" in out
    assert exit_code == 0


def test_cli_missing_file(capsys):
    assert main(["email", "no_existe.eml"]) == 2
