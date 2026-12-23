"""Banco de pruebas: mide la calidad del scorer sobre el corpus etiquetado.

Convierte "¿detecta bien?" en números reproducibles. Corre el scorer logístico
(`ml/scoring.py`) sobre cada muestra de `ml/corpus.py`, compara su veredicto
(confianza >= umbral) con la etiqueta real y calcula la matriz de confusión y
las métricas estándar:

  - **precisión**  = TP / (TP + FP)   ¿cuántas alertas eran de verdad?
  - **recall**     = TP / (TP + FN)   ¿cuántas amenazas pillé?
  - **f1**         = media armónica de precisión y recall
  - **exactitud**  = (TP + TN) / total
  - **especificidad** = TN / (TN + FP)  ¿cuánto ruido benigno dejé pasar?

También barre umbrales para encontrar el de mejor F1 — útil para calibrar y,
más adelante, para el entrenamiento de pesos.

Todo es PURO y determinista: no toca red, /proc ni ficheros. Ejecutable como
``python -m centinel.ml.benchmark`` para imprimir el informe actual.

MITRE: transversal — instrumento de calidad de toda la detección.
"""
from __future__ import annotations

from dataclasses import dataclass

from centinel.ml.corpus import CORPUS, Sample
from centinel.ml.scoring import HIGH_CONFIDENCE, score_actor


@dataclass(frozen=True)
class Metrics:
    """Resultado de evaluar el scorer a un umbral dado."""

    threshold: float
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def precision(self) -> float:
        d = self.tp + self.fp
        return round(self.tp / d, 4) if d else 0.0

    @property
    def recall(self) -> float:
        d = self.tp + self.fn
        return round(self.tp / d, 4) if d else 0.0

    @property
    def specificity(self) -> float:
        d = self.tn + self.fp
        return round(self.tn / d, 4) if d else 0.0

    @property
    def accuracy(self) -> float:
        return round((self.tp + self.tn) / self.total, 4) if self.total else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return round(2 * p * r / (p + r), 4) if (p + r) else 0.0

    def as_dict(self) -> dict:
        return {
            "threshold": self.threshold,
            "tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn,
            "precision": self.precision, "recall": self.recall,
            "specificity": self.specificity, "accuracy": self.accuracy,
            "f1": self.f1,
        }


def _predict(sample: Sample, threshold: float) -> int:
    """1 si el scorer marca la muestra como maliciosa a ese umbral."""
    return 1 if score_actor(**sample.signals()) >= threshold else 0


def evaluate(
    samples: tuple[Sample, ...] = CORPUS,
    threshold: float = HIGH_CONFIDENCE,
) -> Metrics:
    """Matriz de confusión + métricas del scorer sobre ``samples``."""
    tp = fp = tn = fn = 0
    for s in samples:
        pred = _predict(s, threshold)
        if s.label == 1 and pred == 1:
            tp += 1
        elif s.label == 0 and pred == 1:
            fp += 1
        elif s.label == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    return Metrics(threshold=round(threshold, 4), tp=tp, fp=fp, tn=tn, fn=fn)


def misclassified(
    samples: tuple[Sample, ...] = CORPUS,
    threshold: float = HIGH_CONFIDENCE,
) -> list[tuple[Sample, float]]:
    """Muestras que el scorer clasifica mal, con su confianza (para depurar)."""
    out: list[tuple[Sample, float]] = []
    for s in samples:
        conf = score_actor(**s.signals())
        if (conf >= threshold) != (s.label == 1):
            out.append((s, conf))
    return out


def sweep_thresholds(
    samples: tuple[Sample, ...] = CORPUS,
    step: float = 0.05,
) -> tuple[Metrics, list[Metrics]]:
    """Evalúa en umbrales 0..1 y devuelve (mejor_por_f1, todos)."""
    grid: list[Metrics] = []
    t = 0.0
    while t <= 1.0 + 1e-9:
        grid.append(evaluate(samples, threshold=round(t, 4)))
        t += step
    best = max(grid, key=lambda m: (m.f1, m.accuracy))
    return best, grid


def report(samples: tuple[Sample, ...] = CORPUS) -> str:
    """Informe de texto del scorer actual sobre el corpus."""
    from centinel.ml.corpus import counts

    c = counts()
    m = evaluate(samples)
    best, _ = sweep_thresholds(samples)
    lines = [
        "== Banco de pruebas de detección (scorer logístico) ==",
        f"corpus: {c['total']} muestras "
        f"({c['maliciosos']} maliciosas / {c['benignos']} benignas)",
        "",
        f"umbral por defecto (HIGH_CONFIDENCE={HIGH_CONFIDENCE}):",
        f"  precisión={m.precision}  recall={m.recall}  f1={m.f1}  "
        f"exactitud={m.accuracy}  especificidad={m.specificity}",
        f"  confusión: TP={m.tp} FP={m.fp} TN={m.tn} FN={m.fn}",
        "",
        f"mejor umbral por F1: {best.threshold} -> "
        f"f1={best.f1} precisión={best.precision} recall={best.recall}",
    ]
    bad = misclassified(samples)
    if bad:
        lines.append("")
        lines.append(f"mal clasificadas ({len(bad)}):")
        for s, conf in bad:
            tipo = "FN" if s.label == 1 else "FP"
            lines.append(f"  [{tipo}] {s.name}  (conf={conf})")
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover - utilidad de línea de comandos
    print(report())
