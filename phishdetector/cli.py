import argparse
import json
import os
import sys

from . import __version__
from .email_analyzer import analyze_email
from .url_analyzer import analyze_url

COLORS = {"ALTO": "\033[91m", "MEDIO": "\033[93m", "BAJO": "\033[92m"}
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="phishdetector",
        description="Analiza URLs o correos (.eml) y calcula un puntaje de riesgo de phishing.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    url_parser = subparsers.add_parser("url", help="Analiza una o más URLs")
    url_parser.add_argument("urls", nargs="+", help="URL(s) a analizar")

    email_parser = subparsers.add_parser("email", help="Analiza uno o más archivos .eml")
    email_parser.add_argument("files", nargs="+", help="Ruta(s) a archivos .eml")

    for sub in (url_parser, email_parser):
        sub.add_argument("--json", action="store_true", help="Salida en formato JSON")
        sub.add_argument("--no-color", action="store_true", help="Desactiva los colores")
    return parser


def score_bar(score, width=20):
    filled = round(score / 100 * width)
    return "#" * filled + "." * (width - filled)


def render_report(report, use_color=True):
    def paint(text, code):
        return f"{code}{text}{RESET}" if use_color else text

    color = COLORS[report.level]
    lines = [
        "",
        paint(f"{report.kind}: {report.target}", BOLD),
        "-" * 60,
        f"Puntaje: {paint(f'{report.score}/100', color)}  "
        f"{paint(score_bar(report.score), color)}  Nivel: {paint(report.level, BOLD + color)}",
        "",
    ]

    if not report.findings:
        lines.append("No se encontraron indicadores.")
    else:
        lines.append("Indicadores encontrados:")
        for finding in sorted(report.findings, key=lambda f: f.points, reverse=True):
            points = f"{finding.points:+d}"
            lines.append(f"  [{points:>4}] {paint(finding.title, BOLD)}")
            lines.append(f"         {paint(finding.explanation, DIM)}")

    return "\n".join(lines)


def main(argv=None):
    args = build_parser().parse_args(argv)

    if args.command == "url":
        reports = [analyze_url(u) for u in args.urls]
    else:
        reports = []
        for path in args.files:
            if not os.path.isfile(path):
                print(f"Error: no existe el archivo '{path}'", file=sys.stderr)
                return 2
            reports.append(analyze_email(path))

    if args.json:
        data = [r.to_dict() for r in reports]
        print(json.dumps(data[0] if len(data) == 1 else data, ensure_ascii=False, indent=2))
    else:
        use_color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        for report in reports:
            print(render_report(report, use_color))

    # exit code 1 si hay riesgo alto
    return 1 if any(r.level == "ALTO" for r in reports) else 0
