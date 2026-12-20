"""Detección de anomalías con aprendizaje automático (Isolation Forest).

Las reglas y el scoring logístico detectan lo que ya sabemos describir: fuerza
bruta, escaneo, canaries... Un ataque nuevo que no encaja en ninguna regla
pasa por debajo. Esta capa aprende **cómo se ve el tráfico normal** de la
máquina y avisa cuando una IP se comporta distinto, aunque ninguna regla salte.

Cómo funciona:

  1. **Ventanas por IP.** Los eventos de cada `src_ip` se agrupan en ventanas
     de `window` segundos (60 por defecto). De cada ventana salen 8 features:
     volumen, puertos y destinos distintos, usuarios probados, proporción de
     fallos, variedad de tipos de evento, severidad media y ritmo.
  2. **Isolation Forest.** Un bosque de árboles que parte el espacio de
     features al azar. Lo normal está apiñado y cuesta muchos cortes aislarlo;
     lo raro queda aislado en pocos cortes. El score (0..1) sale de la
     profundidad media: cerca de 1 = muy anómalo (Liu, Ting y Zhou, 2008).
  3. **Control de rango (novedad).** El Isolation Forest falla en un caso
     conocido: si en el tráfico normal una feature casi no varía (p. ej.
     "IPs destino" siempre vale 1), un valor 25 cae en la misma rama que el 1 y
     no se aísla. Por eso el score final es el mayor entre el del bosque y una
     medida de cuánto se sale cada feature del rango visto al entrenar.
  4. **Umbral calibrado.** Al entrenar se fija el umbral en el percentil 99,5
     de los scores del propio tráfico normal (con un suelo de 0,60), así el
     ruido de fondo no dispara alertas.

Decisiones de diseño:

  - **Cero dependencias.** Implementación en Python puro (como el resto de
    CENTINEL): no hace falta scikit-learn ni numpy para entrenar ni para
    puntuar. Es determinista con la misma semilla.
  - **Modelo en JSON, nunca pickle.** Cargar un pickle ajeno ejecuta código.
    El modelo se guarda firmado con HMAC (vía `BaselineStore`): si alguien lo
    edita para "envenenar" la base y ocultar un ataque, la firma no cuadra y
    no se carga.
  - **Solo alerta, no bloquea.** Un falso positivo de ML no debe cortar a un
    usuario legítimo. Las alertas van al dashboard, al store y al alerter,
    pero la respuesta activa sigue dependiendo del motor de correlación.
  - **Explicable.** Cada alerta dice qué features se salieron de lo normal
    (p. ej. "puertos_destino 41, normal hasta 2").

MITRE: transversal (detección de comportamiento desconocido, TA0043/TA0007).
"""
from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Iterable

from ..core import Severity, ThreatEvent

MODEL_VERSION = 1

# Orden fijo de features: el modelo guarda índices, no nombres.
FEATURES: tuple[str, ...] = (
    "eventos",          # nº de eventos en la ventana
    "puertos_destino",  # puertos destino distintos
    "ips_destino",      # IPs destino distintas
    "usuarios",         # usuarios distintos probados
    "ratio_fallos",     # fallos de login / eventos
    "tipos",            # tipos de evento distintos
    "severidad_media",  # severidad media (0..4)
    "eventos_por_seg",  # ritmo dentro de la ventana
)

# Features de conteo: se pasan por log1p para que un flood no aplaste la escala.
_LOG_FEATURES = {0, 1, 2, 3, 5, 7}
_FAIL_KINDS = {"login_fail", "login_invalid_user"}
# Eventos que no se vuelven a meter en el modelo (son salidas, no tráfico).
_SKIP_SOURCES = {"correlation", "anomaly"}

# Topes de memoria: un atacante no puede inflar sets ni IPs sin límite.
_MAX_SET = 1024
_MAX_IPS = 10_000

DEFAULT_WINDOW = 60.0
MIN_EVENTS = 3          # ventanas con menos eventos no se entrenan ni puntúan
DEFAULT_TREES = 100
DEFAULT_SAMPLE = 256
THRESHOLD_QUANTILE = 0.995
THRESHOLD_FLOOR = 0.60


# ---------------------------------------------------------------- ventanas

@dataclass
class _Window:
    start: float
    last: float
    n: int = 0
    fails: int = 0
    sev_sum: int = 0
    ports: set = field(default_factory=set)
    dsts: set = field(default_factory=set)
    users: set = field(default_factory=set)
    kinds: set = field(default_factory=set)

    def add(self, ev: ThreatEvent) -> None:
        self.n += 1
        self.last = max(self.last, ev.ts)
        self.sev_sum += int(ev.severity)
        if ev.kind in _FAIL_KINDS:
            self.fails += 1
        for s, v in ((self.ports, ev.dst_port), (self.dsts, ev.dst_ip),
                     (self.users, ev.user), (self.kinds, ev.kind)):
            if v is not None and v != "" and len(s) < _MAX_SET:
                s.add(v)

    def features(self, window: float) -> dict[str, float]:
        span = max(self.last - self.start, 1.0)
        span = min(span, window)
        return {
            "eventos": float(self.n),
            "puertos_destino": float(len(self.ports)),
            "ips_destino": float(len(self.dsts)),
            "usuarios": float(len(self.users)),
            "ratio_fallos": self.fails / self.n if self.n else 0.0,
            "tipos": float(len(self.kinds)),
            "severidad_media": self.sev_sum / self.n if self.n else 0.0,
            "eventos_por_seg": self.n / span,
        }


class WindowAggregator:
    """Agrupa eventos por `src_ip` en ventanas fijas de `window` segundos.

    `add()` devuelve las ventanas que se cerraron (las de IPs cuya ventana ya
    venció respecto al `ts` del evento entrante). `flush()` cierra todas."""

    def __init__(self, window: float = DEFAULT_WINDOW) -> None:
        self.window = float(window)
        self._open: dict[str, _Window] = {}

    def _close_expired(self, now: float) -> list[tuple[str, float, dict]]:
        out = []
        for ip in [ip for ip, w in self._open.items()
                   if now - w.start >= self.window]:
            w = self._open.pop(ip)
            out.append((ip, w.start, w.features(self.window)))
        return out

    def add(self, ev: ThreatEvent) -> list[tuple[str, float, dict]]:
        if not ev.src_ip or ev.source in _SKIP_SOURCES:
            return []
        closed = self._close_expired(ev.ts)
        w = self._open.get(ev.src_ip)
        if w is None:
            if len(self._open) >= _MAX_IPS:
                # Bajo flood de IPs: cerramos la ventana más vieja para dejar
                # sitio en vez de crecer sin límite.
                oldest = min(self._open, key=lambda k: self._open[k].start)
                ow = self._open.pop(oldest)
                closed.append((oldest, ow.start, ow.features(self.window)))
            w = self._open[ev.src_ip] = _Window(start=ev.ts, last=ev.ts)
        w.add(ev)
        return closed

    def flush(self, now: float | None = None) -> list[tuple[str, float, dict]]:
        if now is not None:
            return self._close_expired(now)
        out = [(ip, w.start, w.features(self.window))
               for ip, w in self._open.items()]
        self._open.clear()
        return out


def windows_from_events(events: Iterable[ThreatEvent],
                        window: float = DEFAULT_WINDOW) -> list[dict]:
    """Convierte un historial de eventos (ordenado por ts) en features por
    ventana. Es lo que usa el entrenamiento."""
    agg = WindowAggregator(window)
    rows: list[dict] = []
    for ev in sorted(events, key=lambda e: e.ts):
        rows.extend(f for _, _, f in agg.add(ev))
    rows.extend(f for _, _, f in agg.flush())
    return rows


def _vector(feats: dict[str, float]) -> list[float]:
    v = []
    for i, name in enumerate(FEATURES):
        x = float(feats.get(name, 0.0))
        v.append(math.log1p(max(x, 0.0)) if i in _LOG_FEATURES else x)
    return v


# ---------------------------------------------------------- isolation forest

def _c(n: int) -> float:
    """Longitud media de búsqueda fallida en un BST de n nodos (normaliza)."""
    if n > 2:
        return 2.0 * (math.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n
    if n == 2:
        return 1.0
    return 0.0


def _build_tree(rows: list[list[float]], depth: int, max_depth: int,
                rng: random.Random) -> list:
    """Árbol como listas anidadas (serializable a JSON):
    hoja = [tamaño]; nodo = [feature, corte, izquierda, derecha]."""
    if depth >= max_depth or len(rows) <= 1:
        return [len(rows)]
    dims = list(range(len(rows[0])))
    rng.shuffle(dims)
    for f in dims:                       # primera feature con rango > 0
        lo = min(r[f] for r in rows)
        hi = max(r[f] for r in rows)
        if hi > lo:
            split = rng.uniform(lo, hi)
            left = [r for r in rows if r[f] < split]
            right = [r for r in rows if r[f] >= split]
            return [f, split,
                    _build_tree(left, depth + 1, max_depth, rng),
                    _build_tree(right, depth + 1, max_depth, rng)]
    return [len(rows)]                   # todas iguales: no se puede partir


def _path_length(tree: list, x: list[float], depth: int = 0) -> float:
    while len(tree) == 4:
        f, split, left, right = tree
        tree = left if x[f] < split else right
        depth += 1
    return depth + _c(int(tree[0]))


def _quantile(values: list[float], q: float) -> float:
    s = sorted(values)
    if not s:
        return 0.0
    k = min(len(s) - 1, max(0, int(math.ceil(q * len(s))) - 1))
    return s[k]


class AnomalyModel:
    """Isolation Forest entrenado + metadatos para explicar y validar."""

    def __init__(self, data: dict) -> None:
        if not isinstance(data, dict) or data.get("version") != MODEL_VERSION:
            raise ValueError("modelo de anomalías con versión desconocida")
        if list(data.get("features", [])) != list(FEATURES):
            raise ValueError("el modelo usa otras features; reentrena")
        trees = data.get("trees")
        if not isinstance(trees, list) or not trees:
            raise ValueError("modelo sin árboles")
        self.data = data
        self.trees = trees
        self.sample_size = int(data["sample_size"])
        self.threshold = float(data["threshold"])
        self.window = float(data.get("window", DEFAULT_WINDOW))
        self.normal_max: dict[str, float] = dict(data.get("normal_max", {}))
        env = data.get("envelope") or {}
        self._env_max = [float(x) for x in env.get("max", [])]
        self._env_med = [float(x) for x in env.get("median", [])]
        if len(self._env_max) != len(FEATURES) or \
                len(self._env_med) != len(FEATURES):
            raise ValueError("modelo sin rango de entrenamiento; reentrena")
        self._cn = _c(self.sample_size) or 1.0

    @classmethod
    def train(cls, rows: list[dict], *, n_trees: int = DEFAULT_TREES,
              sample_size: int = DEFAULT_SAMPLE, seed: int = 1337,
              window: float = DEFAULT_WINDOW, source: str = "") -> "AnomalyModel":
        rows = [r for r in rows if r.get("eventos", 0) >= MIN_EVENTS]
        if len(rows) < 16:
            raise ValueError(
                f"muy pocas ventanas para entrenar ({len(rows)}); hacen falta "
                f"al menos 16")
        rng = random.Random(seed)
        vecs = [_vector(r) for r in rows]
        psi = min(sample_size, len(vecs))
        max_depth = int(math.ceil(math.log2(max(psi, 2))))
        trees = [_build_tree(rng.sample(vecs, psi), 0, max_depth, rng)
                 for _ in range(n_trees)]
        data = {
            "version": MODEL_VERSION,
            "features": list(FEATURES),
            "window": float(window),
            "sample_size": psi,
            "threshold": 0.0,
            "trees": trees,
            "n_samples": len(rows),
            "trained_on": source,
            "trained_at": time.time(),
            # Rango visto por feature (espacio transformado) para la novedad.
            "envelope": {
                "max": [max(v[i] for v in vecs) for i in range(len(FEATURES))],
                "median": [_quantile([v[i] for v in vecs], 0.5)
                           for i in range(len(FEATURES))],
            },
            # Techo "normal" de cada feature (p99) para explicar alertas.
            "normal_max": {name: round(_quantile([r[name] for r in rows], 0.99), 3)
                           for name in FEATURES},
        }
        model = cls(data)
        scores = [model.score_vector(v) for v in vecs]
        model.threshold = max(THRESHOLD_FLOOR,
                              round(_quantile(scores, THRESHOLD_QUANTILE), 4))
        data["threshold"] = model.threshold
        return model

    def forest_score(self, v: list[float]) -> float:
        """Score clásico del Isolation Forest: 2^(-E[h(x)] / c(ψ))."""
        mean = sum(_path_length(t, v) for t in self.trees) / len(self.trees)
        return 2.0 ** (-mean / self._cn)

    def novelty_score(self, v: list[float]) -> float:
        """0..1 según cuánto supera alguna feature el máximo visto al
        entrenar, medido en "anchos normales" (máximo - mediana, mínimo 0,5)."""
        worst = 0.0
        for x, hi, med in zip(v, self._env_max, self._env_med):
            spread = max(hi - med, 0.5)
            worst = max(worst, (x - hi) / spread)
        return math.tanh(worst / 2.0) if worst > 0 else 0.0

    def score_vector(self, v: list[float]) -> float:
        return max(self.forest_score(v), self.novelty_score(v))

    def score(self, feats: dict[str, float]) -> float:
        """Score de anomalía 0..1 (más alto = más raro)."""
        return self.score_vector(_vector(feats))

    def explain(self, feats: dict[str, float], top: int = 3) -> list[str]:
        """Features que superan su techo normal, de mayor a menor exceso."""
        out = []
        for name in FEATURES:
            x = float(feats.get(name, 0.0))
            ref = float(self.normal_max.get(name, 0.0))
            if x > ref:
                excess = (x - ref) / (ref if ref > 0 else 1.0)
                out.append((excess, name, x, ref))
        out.sort(reverse=True)
        return [f"{name} {_fmt(x)} (normal hasta {_fmt(ref)})"
                for _, name, x, ref in out[:top]]

    def to_dict(self) -> dict:
        return self.data


def _fmt(x: float) -> str:
    return str(int(x)) if float(x).is_integer() else f"{x:.2f}"


# ------------------------------------------------------- detector en vivo

class AnomalyDetector:
    """Observa el flujo de eventos y emite alertas `traffic_anomaly`.

    Uso en el pipeline:
        alerts = detector.observe(ev)   # 0..n alertas por evento
    """

    def __init__(self, model: AnomalyModel, *, min_events: int = MIN_EVENTS,
                 cooldown: float = 300.0) -> None:
        self.model = model
        self.agg = WindowAggregator(model.window)
        self.min_events = min_events
        self.cooldown = cooldown
        self._last_alert: dict[str, float] = {}
        self.scored = 0
        self.alerts = 0

    def _judge(self, closed: list[tuple[str, float, dict]]) -> list[ThreatEvent]:
        out = []
        for ip, start, feats in closed:
            if feats["eventos"] < max(self.min_events, 1):
                continue          # muy pocos datos para opinar
            self.scored += 1
            s = self.model.score(feats)
            if s < self.model.threshold:
                continue
            end = start + self.model.window
            if end - self._last_alert.get(ip, -1e18) < self.cooldown:
                continue          # no inundar con la misma IP
            self._last_alert[ip] = end
            if len(self._last_alert) > _MAX_IPS:
                self._last_alert.pop(next(iter(self._last_alert)))
            self.alerts += 1
            why = self.model.explain(feats)
            sev = Severity.HIGH if s >= self.model.threshold + 0.10 \
                else Severity.MEDIUM
            out.append(ThreatEvent(
                ts=end, source="anomaly", kind="traffic_anomaly", src_ip=ip,
                severity=sev,
                message=(f"Comportamiento anómalo (IA, score {s:.2f} ≥ "
                         f"{self.model.threshold:.2f})"
                         + (": " + "; ".join(why) if why else "")),
                enrichment={"anomaly": {"score": round(s, 4),
                                        "threshold": self.model.threshold,
                                        "features": {k: round(v, 3)
                                                     for k, v in feats.items()},
                                        "why": why}},
                tags={"ml", "anomaly"}))
        return out

    def observe(self, ev: ThreatEvent) -> list[ThreatEvent]:
        return self._judge(self.agg.add(ev))

    def flush(self, now: float | None = None) -> list[ThreatEvent]:
        return self._judge(self.agg.flush(now))
