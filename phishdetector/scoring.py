# puntaje: cada indicador suma puntos, el total va de 0 a 100

from dataclasses import dataclass, field

MEDIUM_THRESHOLD = 25
HIGH_THRESHOLD = 50
MAX_SCORE = 100


@dataclass
class Finding:

    points: int  # puede ser negativo (ej: dmarc=pass)
    title: str
    explanation: str


@dataclass
class Report:

    target: str
    kind: str  # "url" o "email"
    findings: list = field(default_factory=list)

    def add(self, points, title, explanation):
        self.findings.append(Finding(points, title, explanation))

    def extend(self, other_findings):
        self.findings.extend(other_findings)

    @property
    def score(self):
        total = sum(f.points for f in self.findings)
        return max(0, min(MAX_SCORE, total))

    @property
    def level(self):
        if self.score >= HIGH_THRESHOLD:
            return "ALTO"
        if self.score >= MEDIUM_THRESHOLD:
            return "MEDIO"
        return "BAJO"

    def to_dict(self):
        return {
            "target": self.target,
            "kind": self.kind,
            "score": self.score,
            "level": self.level,
            "findings": [
                {"points": f.points, "title": f.title, "explanation": f.explanation}
                for f in self.findings
            ],
        }
