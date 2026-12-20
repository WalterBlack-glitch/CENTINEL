"""Entrenamiento, validación y persistencia del modelo de anomalías.

Fuentes de entrenamiento:

  - **sintético** (por defecto): un día de tráfico normal generado aquí mismo
    (administradores entrando por SSH con algún error de tecleo, clientes web
    a 80/443, un monitor de disponibilidad). Sirve para que la capa funcione
    desde el primer arranque. No es un dataset público: lo genera CENTINEL.
  - **event store** (`--anomaly-from-db`): el historial real de la máquina.
    Es lo recomendado tras unos días de uso, porque cada red tiene su "normal".

El modelo se guarda firmado (HMAC) con `BaselineStore`, nunca con pickle.
"""
from __future__ import annotations

import os
import random
import sqlite3
from dataclasses import dataclass

from ..baseline_store import BaselineStore
from ..core import Severity, ThreatEvent
from .anomaly import DEFAULT_WINDOW, MIN_EVENTS, AnomalyDetector, \
    AnomalyModel, windows_from_events

MODEL_NAME = "anomaly_model"
_T0 = 1_700_000_000.0   # epoch fijo: el tráfico sintético es reproducible


def default_model_dir() -> str:
    return os.path.join(os.path.expanduser("~"), ".local", "share",
                        "centinel", "anomaly")


# ---------------------------------------------------------- tráfico sintético

def synthetic_normal_events(hours: float = 24.0, seed: int = 7,
                            t0: float = _T0) -> list[ThreatEvent]:
    """Tráfico "normal" de un servidor pequeño durante `hours` horas."""
    rng = random.Random(seed)
    evs: list[ThreatEvent] = []
    end = t0 + hours * 3600
    admins = [("192.168.1.10", "cris"), ("192.168.1.11", "deploy"),
              ("10.0.0.5", "backup")]
    # Administradores: sesiones SSH esporádicas, a veces un fallo de tecleo.
    t = t0
    while t < end:
        t += rng.expovariate(1 / 900)            # ~1 sesión cada 15 min
        ip, user = rng.choice(admins)
        if rng.random() < 0.15:
            evs.append(ThreatEvent(ts=t, source="authlog", kind="login_fail",
                                   src_ip=ip, user=user, dst_port=22,
                                   severity=Severity.LOW))
            t += rng.uniform(2, 8)
        evs.append(ThreatEvent(ts=t, source="authlog", kind="login_success",
                               src_ip=ip, user=user, dst_port=22,
                               severity=Severity.INFO))
    # Despliegues automáticos: ráfagas de 3-6 sesiones SSH en un minuto.
    t = t0
    while t < end:
        t += rng.expovariate(1 / 2400)           # ~1 despliegue cada 40 min
        ip, user = rng.choice(admins[1:])
        tt = t
        for _ in range(rng.randint(3, 6)):
            if rng.random() < 0.1:
                evs.append(ThreatEvent(ts=tt, source="authlog",
                                       kind="login_fail", src_ip=ip, user=user,
                                       dst_port=22, severity=Severity.LOW))
                tt += rng.uniform(1, 4)
            evs.append(ThreatEvent(ts=tt, source="authlog",
                                   kind="login_success", src_ip=ip, user=user,
                                   dst_port=22, severity=Severity.INFO))
            tt += rng.uniform(3, 12)
    # Clientes web: ráfagas cortas de SYN a 80/443 desde IPs públicas variadas.
    t = t0
    while t < end:
        t += rng.expovariate(1 / 20)             # ~3 clientes por minuto
        ip = f"{rng.randint(20, 220)}.{rng.randint(0, 255)}." \
             f"{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        port = 443 if rng.random() < 0.8 else 80
        for _ in range(rng.randint(1, 6)):
            evs.append(ThreatEvent(ts=t, source="sniffer", kind="tcp_syn",
                                   src_ip=ip, dst_ip="192.168.1.2",
                                   dst_port=port, severity=Severity.INFO))
            t += rng.uniform(0.05, 3.0)
    # Monitor de disponibilidad: 1 SYN a 443 cada minuto.
    t = t0
    while t < end:
        evs.append(ThreatEvent(ts=t, source="sniffer", kind="tcp_syn",
                               src_ip="34.120.10.20", dst_ip="192.168.1.2",
                               dst_port=443, severity=Severity.INFO))
        t += 60 + rng.uniform(-1, 1)
    evs.sort(key=lambda e: e.ts)
    return evs


def synthetic_attack_events(seed: int = 99,
                            t0: float = _T0 + 90_000) -> dict[str, list[ThreatEvent]]:
    """Ataques sintéticos para validar el modelo (no se usan para entrenar)."""
    rng = random.Random(seed)
    atk: dict[str, list[ThreatEvent]] = {}
    # Escaneo de puertos: un origen toca 40 puertos en ~30 s.
    atk["escaneo de puertos"] = [
        ThreatEvent(ts=t0 + i * 0.7, source="sniffer", kind="tcp_syn",
                    src_ip="203.0.113.50", dst_ip="192.168.1.2", dst_port=p,
                    severity=Severity.INFO)
        for i, p in enumerate(rng.sample(range(1, 10000), 40))]
    # Password spraying: 12 usuarios distintos, todos fallidos.
    users = ["root", "admin", "oracle", "postgres", "test", "git", "ubuntu",
             "pi", "ftp", "www", "mysql", "guest"]
    atk["password spraying"] = [
        ThreatEvent(ts=t0 + 200 + i * 3, source="authlog", kind="login_fail",
                    src_ip="198.51.100.7", user=u, dst_port=22,
                    severity=Severity.LOW)
        for i, u in enumerate(users)]
    # Barrido lateral: una IP interna abre conexiones a 25 hosts de la LAN.
    # Ninguna regla de CENTINEL lo cubre: es el caso para el que sirve la IA.
    atk["barrido lateral (sin regla)"] = [
        ThreatEvent(ts=t0 + 400 + i * 1.5, source="sniffer", kind="tcp_syn",
                    src_ip="192.168.1.10", dst_ip=f"192.168.1.{100 + i}",
                    dst_port=445, severity=Severity.INFO)
        for i in range(25)]
    # Flood: 300 SYN a 443 en un minuto desde una sola IP.
    atk["flood a 443"] = [
        ThreatEvent(ts=t0 + 600 + i * 0.2, source="sniffer", kind="tcp_syn",
                    src_ip="192.0.2.99", dst_ip="192.168.1.2", dst_port=443,
                    severity=Severity.INFO)
        for i in range(300)]
    return atk


# ------------------------------------------------------- historial real

def events_from_db(path: str, limit: int = 500_000) -> list[ThreatEvent]:
    """Lee el event store en solo lectura (no toca la cadena HMAC)."""
    uri = "file:" + os.path.abspath(path) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        cur = conn.execute(
            "SELECT ts,source,kind,src_ip,dst_ip,dst_port,user,severity "
            "FROM events WHERE src_ip IS NOT NULL "
            "AND COALESCE(source,'') NOT IN ('correlation','anomaly') "
            "ORDER BY ts DESC LIMIT ?", (int(limit),))
        out = [ThreatEvent(ts=r[0], source=r[1] or "", kind=r[2] or "",
                           src_ip=r[3], dst_ip=r[4], dst_port=r[5], user=r[6],
                           severity=Severity(min(max(int(r[7] or 0), 0), 4)))
               for r in cur.fetchall()]
    finally:
        conn.close()
    out.reverse()
    return out


# ------------------------------------------------- entrenar y validar

@dataclass
class TrainReport:
    source: str
    windows: int
    threshold: float
    false_positive_rate: float
    detected: dict[str, bool]

    def text(self) -> str:
        lines = [f"[centinel] modelo de anomalías entrenado con {self.source}",
                 f"  ventanas de entrenamiento: {self.windows}",
                 f"  umbral de alerta: {self.threshold:.3f}",
                 f"  falsos positivos en tráfico normal nuevo: "
                 f"{self.false_positive_rate:.1%}"]
        for name, hit in self.detected.items():
            lines.append(f"  {'detectado' if hit else 'NO detectado'}: {name}")
        return "\n".join(lines)


def validate(model: AnomalyModel) -> tuple[float, dict[str, bool]]:
    """Mide el modelo con datos que no vio: un día normal con otra semilla y
    los ataques sintéticos."""
    held = synthetic_normal_events(hours=6, seed=2024, t0=_T0 + 200_000)
    rows = [r for r in windows_from_events(held, model.window)
            if r["eventos"] >= MIN_EVENTS]
    fp = sum(model.score(r) >= model.threshold for r in rows)
    fpr = fp / len(rows) if rows else 0.0
    detected = {}
    for name, evs in synthetic_attack_events().items():
        det = AnomalyDetector(model, cooldown=0)
        alerts = [a for e in evs for a in det.observe(e)] + det.flush()
        detected[name] = bool(alerts)
    return fpr, detected


def train_model(db_path: str | None = None, *, window: float = DEFAULT_WINDOW,
                seed: int = 1337) -> tuple[AnomalyModel, TrainReport]:
    if db_path:
        evs = events_from_db(db_path)
        source = f"el event store ({len(evs)} eventos)"
    else:
        evs = synthetic_normal_events()
        source = "tráfico normal sintético (24 h generadas por CENTINEL)"
    rows = windows_from_events(evs, window)
    model = AnomalyModel.train(rows, window=window, seed=seed,
                               source="event_store" if db_path else "sintetico")
    fpr, detected = validate(model)
    return model, TrainReport(source, int(model.data["n_samples"]),
                              model.threshold, fpr, detected)


def save_model(model: AnomalyModel, model_dir: str) -> None:
    BaselineStore(model_dir).save(MODEL_NAME, model.to_dict())


def load_model(model_dir: str) -> AnomalyModel | None:
    """Carga el modelo firmado. None si no existe o la firma no cuadra."""
    data = BaselineStore(model_dir).load(MODEL_NAME)
    if data is None:
        return None
    try:
        return AnomalyModel(data)
    except (ValueError, KeyError, TypeError):
        return None


def load_or_train(model_dir: str) -> tuple[AnomalyModel, str]:
    """Para el arranque con --anomaly: usa el modelo guardado o entrena la
    base sintética la primera vez."""
    model = load_model(model_dir)
    if model is not None:
        return model, f"modelo cargado de {model_dir}"
    existed = os.path.exists(os.path.join(model_dir, MODEL_NAME + ".json"))
    model, rep = train_model()
    try:
        save_model(model, model_dir)
        where = f"guardado en {model_dir}"
    except OSError:
        where = "solo en memoria"
    if existed:
        return model, ("AVISO: el modelo guardado no era válido (¿firma rota o "
                       "manipulado?); reentrené la base sintética "
                       f"({where})")
    return model, f"primer arranque: base sintética entrenada ({where})"
