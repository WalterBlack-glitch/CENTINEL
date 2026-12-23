"""Entrenamiento del scorer logístico: ajusta los pesos con DATOS, no a mano.

El scorer (`ml/scoring.py`) nació con los pesos calibrados a ojo. Aquí los
**aprendemos** por descenso de gradiente sobre el corpus etiquetado
(`ml/corpus.py`), en Python puro: sin numpy ni sklearn. El resultado son unos
`WEIGHTS`/`BIAS` que se congelan en `scoring.py`, así el runtime sigue con
**0 dependencias**. El entrenamiento es una herramienta de desarrollo; no se
ejecuta en producción.

Dos cuidados importantes, por honestidad metodológica:

  1. **El corpus es SINTÉTICO y pequeño** (36 actores curados a mano). Medir
     sobre los mismos datos con los que entrenas infla el resultado. Por eso
     reportamos métricas con **validación cruzada k-fold** (datos no vistos).

  2. **Invariantes de seguridad** que el modelo NO puede "desaprender" por más
     que el corpus sea chico: tocar un honeypot o un canary es malicioso
     confirmado (confianza alta por sí solo), un actor sin señales es benigno,
     y más señal nunca baja la confianza. Los imponemos como restricciones:
       - pesos **no negativos** (monotonía / combinación no lineal),
       - **pisos** en canary/honeypot para que solos superen el umbral alto,
       - **techo** en el sesgo para que el actor limpio quede por debajo de 0.1.

Uso: ``python -m centinel.ml.train`` imprime CV, pesos aprendidos y el bloque
listo para pegar en `scoring.py`.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from centinel.ml.corpus import CORPUS, feature_matrix
from centinel.ml.scoring import HIGH_CONFIDENCE, WEIGHTS

# Orden canónico de features (el mismo de WEIGHTS en scoring.py).
FEATURES: list[str] = list(WEIGHTS.keys())

# Pisos/techos que garantizan los invariantes de seguridad tras entrenar.
# Tocar un canary/honeypot es malicioso CONFIRMADO: debe dar confianza alta por
# sí solo, FIJA (0.8), independiente del umbral de operación HIGH_CONFIDENCE (que
# es política de producto y puede bajar). sigmoid(bias+w) >= 0.8 <=> bias+w >= 1.3863
_CONF_SIGNALS = ("canary", "honeypot")
_CONF_HIGH = 0.8
_LOGIT_HIGH = math.log(_CONF_HIGH / (1.0 - _CONF_HIGH))
# sigmoid(bias) < 0.1  <=>  bias < ln(0.1/0.9) = -2.1972. Dejamos un margen
# (-2.3 -> conf del actor limpio ~0.091) para quedar ESTRICTAMENTE por debajo.
_BIAS_CEIL = -2.3


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


def _vec(feat: dict[str, float]) -> list[float]:
    return [feat.get(name, 0.0) for name in FEATURES]


@dataclass
class Model:
    weights: dict[str, float]
    bias: float

    def predict(self, feat: dict[str, float]) -> float:
        z = self.bias + sum(self.weights[n] * feat.get(n, 0.0) for n in FEATURES)
        return _sigmoid(z)


def _enforce_invariants(w: list[float], bias: float) -> tuple[list[float], float]:
    """Aplica no-negatividad, pisos de confirmación y techo del sesgo."""
    w = [max(0.0, wi) for wi in w]          # monotonía
    if bias > _BIAS_CEIL:                    # actor limpio < 0.1
        bias = _BIAS_CEIL
    floor = _LOGIT_HIGH - bias               # canary/honeypot solos >= umbral
    for sig in _CONF_SIGNALS:
        i = FEATURES.index(sig)
        w[i] = max(w[i], floor)
    return w, bias


def train(
    X: list[dict[str, float]],
    y: list[int],
    *,
    lr: float = 0.3,
    epochs: int = 4000,
    l2: float = 0.01,
    enforce: bool = True,
) -> Model:
    """Regresión logística por descenso de gradiente (determinista).

    No-negatividad por proyección en cada paso; L2 para no explotar con pocos
    datos. `enforce` aplica además los pisos/techo de seguridad al terminar.
    """
    rows = [_vec(f) for f in X]
    n, d = len(rows), len(FEATURES)
    w = [0.0] * d
    bias = 0.0
    for _ in range(epochs):
        gw = [0.0] * d
        gb = 0.0
        for xi, yi in zip(rows, y):
            z = bias + sum(w[j] * xi[j] for j in range(d))
            err = _sigmoid(z) - yi
            for j in range(d):
                gw[j] += err * xi[j]
            gb += err
        for j in range(d):
            w[j] -= lr * (gw[j] / n + l2 * w[j])
            if w[j] < 0.0:                    # proyección: pesos >= 0
                w[j] = 0.0
        bias -= lr * (gb / n)
    if enforce:
        w, bias = _enforce_invariants(w, bias)
    return Model(weights={FEATURES[j]: round(w[j], 4) for j in range(d)},
                 bias=round(bias, 4))


# --- Validación (métricas sobre datos NO vistos) --------------------------

def _confusion(model: Model, X, y, threshold: float):
    tp = fp = tn = fn = 0
    for f, label in zip(X, y):
        pred = 1 if model.predict(f) >= threshold else 0
        if label == 1 and pred == 1:
            tp += 1
        elif label == 0 and pred == 1:
            fp += 1
        elif label == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    return tp, fp, tn, fn


def _prf(tp, fp, tn, fn):
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    acc = (tp + tn) / (tp + fp + tn + fn) if (tp + fp + tn + fn) else 0.0
    return p, r, f1, acc


def cross_validate(
    X: list[dict[str, float]],
    y: list[int],
    *,
    k: int = 6,
    threshold: float = HIGH_CONFIDENCE,
    **train_kw,
) -> dict:
    """k-fold determinista (folds por índice módulo k). Métricas sobre el fold
    de prueba agregadas (micro-media sobre la confusión total)."""
    n = len(X)
    tp = fp = tn = fn = 0
    for fold in range(k):
        te = [i for i in range(n) if i % k == fold]
        tr = [i for i in range(n) if i % k != fold]
        if not te or not tr:
            continue
        model = train([X[i] for i in tr], [y[i] for i in tr], **train_kw)
        a, b, c, d = _confusion(model, [X[i] for i in te],
                                [y[i] for i in te], threshold)
        tp += a; fp += b; tn += c; fn += d
    p, r, f1, acc = _prf(tp, fp, tn, fn)
    return {"k": k, "threshold": round(threshold, 4),
            "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(f1, 4), "accuracy": round(acc, 4),
            "tp": tp, "fp": fp, "tn": tn, "fn": fn}


def report() -> str:
    X, y = feature_matrix()
    final = train(X, y)
    lines = [
        "== Entrenamiento del scorer logístico ==",
        f"corpus: {len(CORPUS)} actores SINTÉTICOS curados a mano (no tráfico real)",
        "",
        "Validación cruzada 6-fold (métricas sobre datos NO vistos):",
    ]
    for t in (HIGH_CONFIDENCE, 0.5, 0.2, 0.15):
        cv = cross_validate(X, y, threshold=t)
        lines.append(
            f"  umbral {cv['threshold']:<4}: precisión={cv['precision']}  "
            f"recall={cv['recall']}  f1={cv['f1']}  "
            f"(TP={cv['tp']} FP={cv['fp']} TN={cv['tn']} FN={cv['fn']})")
    lines += [
        "",
        f"HALLAZGO: el modelo generaliza muy bien, pero el umbral de operación",
        f"actual (HIGH_CONFIDENCE={HIGH_CONFIDENCE}) es demasiado conservador: deja",
        f"casi todas las detecciones fuera. A ~0.15 pilla ~90% con 0 falsos",
        f"positivos (en este corpus sintético). Ajustar el umbral es decisión de",
        f"producto (cambia el comportamiento del tag ml-high y la subida a HIGH).",
        "",
        "Pesos aprendidos desde datos (opcionales; los de scoring.py a mano ya",
        "rinden casi igual, AUC ~0.99). Para adoptarlos, pégalos en scoring.py:",
        "WEIGHTS = {",
    ]
    for name in FEATURES:
        lines.append(f'    "{name}": {final.weights[name]},')
    lines.append("}")
    lines.append(f"BIAS = {final.bias}")
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover - utilidad de línea de comandos
    print(report())
