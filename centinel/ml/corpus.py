"""Corpus etiquetado de actores: el "banco de pruebas" de la detección.

¿Por qué existe? El scorer logístico (`ml/scoring.py`) tiene hoy los pesos
calibrados a mano. Para subirlo "a nivel excepcional" hacen falta dos cosas que
no teníamos:

  1. **Medir** la calidad actual con números honestos (precisión/recall), no a
     ojo. Eso lo hace `ml/benchmark.py` corriendo el scorer sobre este corpus.
  2. **Entrenar** los pesos con datos en vez de intuición. El entrenamiento
     (trabajo siguiente) ajusta `WEIGHTS`/`BIAS` para maximizar F1 sobre
     EXACTAMENTE estos mismos vectores.

Por eso el corpus es el cimiento: es el conjunto de verdad-terreno compartido
por la medición y el futuro entrenamiento.

Cada muestra describe un actor con las MISMAS señales que extrae la correlación
(fallos, usuarios, puertos, flags, intel) y su etiqueta real:

  - ``label = 1`` -> malicioso (debería dispararse).
  - ``label = 0`` -> benigno (NO debería dispararse; es ruido operativo normal).

El corpus incluye a propósito **casos de frontera** (evasión justo por debajo
de los umbrales, y benignos ruidosos) porque son los que separan un detector
mediocre de uno excepcional. Todo es PURO: ni /proc, ni red, ni ficheros.

MITRE: transversal — mide y entrena la calidad de todas las capas de detección.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Sample:
    """Un actor etiquetado del corpus.

    Los campos coinciden con los kwargs de `scoring.score_actor`, de modo que
    una muestra se puntúa directamente con ``score_actor(**sample.signals())``.
    """

    name: str          # etiqueta humana corta del escenario
    label: int         # 1 malicioso, 0 benigno
    fails: int = 0
    users: int = 0
    ports: int = 0
    flags: frozenset[str] = field(default_factory=frozenset)
    has_intel: bool = False

    def signals(self) -> dict:
        """Devuelve los kwargs para `score_actor`/`extract_features`."""
        return {
            "fails": self.fails,
            "users": self.users,
            "ports": self.ports,
            "flags": set(self.flags),
            "has_intel": self.has_intel,
        }


def _m(name, **kw) -> Sample:
    return Sample(name=name, label=1, **kw)


def _b(name, **kw) -> Sample:
    return Sample(name=name, label=0, **kw)


# --- Maliciosos (label=1) -------------------------------------------------
# Cubren las TTPs principales más casos de evasión deliberada.
_MALICIOUS: list[Sample] = [
    _m("fuerza bruta SSH clásica", fails=30),
    _m("fuerza bruta intensa", fails=60),
    _m("password spraying amplio", users=18, fails=18),
    _m("spraying sigiloso (1 intento/cuenta)", users=12, fails=12),
    _m("port scan completo", ports=40),
    _m("port scan medio", ports=25),
    _m("recon + auth (campaña multi-técnica)", fails=10, users=4, ports=12),
    _m("beacon C2 (cadencia robótica)", flags=frozenset({"robotico"}), fails=4),
    _m("botnet distribuida", flags=frozenset({"campaign"}), fails=8),
    _m("botnet + cadencia robótica",
       flags=frozenset({"campaign", "robotico"}), fails=6),
    _m("tocó credencial-cebo (canary)", flags=frozenset({"canary"})),
    _m("tocó señuelo (honeypot)", flags=frozenset({"honeypot"})),
    _m("firma de explotación", flags=frozenset({"exploit"}), fails=3),
    _m("exploit + recon", flags=frozenset({"exploit"}), ports=15),
    _m("IP en feed de C2/botnet (intel)", has_intel=True),
    _m("intel + pocos fallos", has_intel=True, fails=5),
    # --- Evasión: por debajo de los umbrales legibles, sin flags fuertes ---
    _m("evasión: brute lento bajo umbral", fails=9),
    _m("evasión: spraying mínimo", users=3, fails=3),
    _m("evasión: scan lento", ports=8),
    _m("evasión: recon ligero multi-técnica", fails=4, users=2, ports=4),
    _m("evasión: brute + scan tenue", fails=7, ports=6),
]

# --- Benignos (label=0) ---------------------------------------------------
# Ruido operativo real que NO debe disparar. Incluye benignos "ruidosos".
_BENIGN: list[Sample] = [
    _b("actor limpio (sin señales)"),
    _b("admin tecleó mal la clave", fails=2),
    _b("admin con dedo gordo", fails=4),
    _b("reintento tras clave caducada", fails=3, users=1),
    _b("monitor toca 1 puerto", ports=1),
    _b("healthcheck 2 puertos", ports=2),
    _b("usuario olvidó usuario y clave", fails=3, users=2),
    _b("cron reconecta", fails=1),
    _b("despliegue toca varios puertos propios", ports=4),
    _b("mañana de lunes: varios logins fallidos", fails=5),
    _b("scanner interno autorizado (leve)", ports=3),
    _b("backup programado", fails=0),
    _b("reinicio de servicio", fails=1, ports=1),
    _b("dev probando puertos locales", ports=5, fails=2),
    _b("rotación de credenciales", fails=4, users=1),
]

# El corpus completo, orden estable (maliciosos y luego benignos).
CORPUS: tuple[Sample, ...] = tuple(_MALICIOUS + _BENIGN)


def labels() -> list[int]:
    """Vector de etiquetas (1/0) en el orden de ``CORPUS``."""
    return [s.label for s in CORPUS]


def counts() -> dict[str, int]:
    """Cuántas muestras de cada clase hay (sanidad del corpus)."""
    pos = sum(1 for s in CORPUS if s.label == 1)
    return {"total": len(CORPUS), "maliciosos": pos, "benignos": len(CORPUS) - pos}


def feature_matrix() -> tuple[list[dict[str, float]], list[int]]:
    """(X, y) listo para entrenar: X = features 0..1 por muestra, y = etiquetas.

    Importa aquí dentro para no crear un ciclo de import con ``scoring``.
    """
    from centinel.ml.scoring import extract_features

    X = [extract_features(**s.signals()) for s in CORPUS]
    y = labels()
    return X, y
