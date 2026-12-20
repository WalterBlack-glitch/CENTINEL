"""Tests de la capa de anomalías (Isolation Forest puro + control de rango).

Sin red, sin root, sin dependencias: entrenan con el tráfico sintético que
genera CENTINEL y validan con ataques que el modelo no vio al entrenar.
"""
import asyncio
import json
import os

import pytest

from centinel.core import Severity, ThreatEvent
from centinel.ml.anomaly import (
    FEATURES, MIN_EVENTS, AnomalyDetector, AnomalyModel, WindowAggregator,
    _MAX_SET, windows_from_events,
)
from centinel.ml.train import (
    MODEL_NAME, events_from_db, load_model, load_or_train, save_model,
    synthetic_attack_events, synthetic_normal_events, train_model, validate,
)


@pytest.fixture(scope="module")
def model():
    m, _ = train_model()
    return m


def _ev(ts, ip="1.2.3.4", **kw):
    return ThreatEvent(ts=ts, src_ip=ip, source=kw.pop("source", "sniffer"),
                       kind=kw.pop("kind", "tcp_syn"), **kw)


# ------------------------------------------------------------- ventanas

def test_ventana_calcula_features():
    agg = WindowAggregator(60)
    agg.add(_ev(0, dst_port=22, dst_ip="10.0.0.1"))
    agg.add(_ev(1, dst_port=80, dst_ip="10.0.0.2", kind="login_fail",
                user="root", severity=Severity.LOW))
    agg.add(_ev(2, dst_port=80, dst_ip="10.0.0.2"))
    [(ip, start, f)] = agg.flush()
    assert ip == "1.2.3.4" and start == 0
    assert f["eventos"] == 3
    assert f["puertos_destino"] == 2
    assert f["ips_destino"] == 2
    assert f["usuarios"] == 1
    assert f["ratio_fallos"] == pytest.approx(1 / 3)
    assert f["tipos"] == 2
    assert set(f) == set(FEATURES)


def test_ventana_se_cierra_al_vencer():
    agg = WindowAggregator(60)
    assert agg.add(_ev(0)) == []
    assert agg.add(_ev(30)) == []
    closed = agg.add(_ev(61, ip="9.9.9.9"))
    assert [c[0] for c in closed] == ["1.2.3.4"]


def test_flush_con_tiempo_solo_cierra_vencidas():
    agg = WindowAggregator(60)
    agg.add(_ev(0))
    agg.add(_ev(50, ip="5.5.5.5"))
    assert [c[0] for c in agg.flush(now=70)] == ["1.2.3.4"]


def test_ignora_salidas_propias_y_eventos_sin_ip():
    agg = WindowAggregator(60)
    assert agg.add(_ev(0, source="correlation")) == []
    assert agg.add(_ev(0, source="anomaly")) == []
    assert agg.add(ThreatEvent(ts=0, kind="persistence_cron")) == []
    assert agg.flush() == []


def test_sets_acotados_contra_flood():
    agg = WindowAggregator(60)
    for i in range(_MAX_SET + 500):
        agg.add(_ev(0.001 * i, dst_port=i))
    [(_, _, f)] = agg.flush()
    assert f["puertos_destino"] == _MAX_SET
    assert f["eventos"] == _MAX_SET + 500


# ------------------------------------------------------------ modelo

def test_ataques_conocidos_y_sin_regla_se_detectan(model):
    fpr, detected = validate(model)
    assert all(detected.values()), detected
    assert "barrido lateral (sin regla)" in detected
    assert fpr < 0.02


def test_trafico_normal_puntua_bajo(model):
    rows = [r for r in windows_from_events(
        synthetic_normal_events(hours=2, seed=555)) if r["eventos"] >= MIN_EVENTS]
    below = sum(model.score(r) < model.threshold for r in rows)
    assert below / len(rows) > 0.98


def test_scores_en_rango(model):
    for evs in synthetic_attack_events().values():
        for f in windows_from_events(evs):
            assert 0.0 <= model.score(f) <= 1.0


def test_umbral_tiene_suelo(model):
    assert model.threshold >= 0.60


def test_explicacion_nombra_la_feature_rara(model):
    scan = synthetic_attack_events()["escaneo de puertos"]
    [f] = windows_from_events(scan)
    why = model.explain(f)
    assert why and why[0].startswith("puertos_destino 40")


def test_novedad_detecta_feature_casi_constante(model):
    # El caso que el bosque solo no aísla: ips_destino casi siempre vale 1.
    lateral = synthetic_attack_events()["barrido lateral (sin regla)"]
    [f] = windows_from_events(lateral)
    from centinel.ml.anomaly import _vector
    assert model.novelty_score(_vector(f)) > model.threshold


def test_entrenamiento_determinista():
    rows = windows_from_events(synthetic_normal_events(hours=3))
    a = AnomalyModel.train(rows, seed=5, n_trees=20)
    b = AnomalyModel.train(rows, seed=5, n_trees=20)
    assert a.trees == b.trees and a.threshold == b.threshold


def test_pocas_ventanas_no_entrena():
    with pytest.raises(ValueError):
        AnomalyModel.train([{n: 1.0 for n in FEATURES}] * 5)


def test_roundtrip_json_mismos_scores(model):
    again = AnomalyModel(json.loads(json.dumps(model.to_dict())))
    f = windows_from_events(synthetic_attack_events()["flood a 443"])[0]
    assert again.score(f) == pytest.approx(model.score(f))
    assert again.threshold == model.threshold


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(version=99),
    lambda d: d.update(features=["otra"]),
    lambda d: d.update(trees=[]),
    lambda d: d.pop("envelope"),
])
def test_modelo_invalido_se_rechaza(model, mutate):
    d = json.loads(json.dumps(model.to_dict()))
    mutate(d)
    with pytest.raises(ValueError):
        AnomalyModel(d)


# ------------------------------------------------------------ detector

def test_detector_emite_alerta_explicada(model):
    det = AnomalyDetector(model)
    alerts = []
    for ev in synthetic_attack_events()["escaneo de puertos"]:
        alerts += det.observe(ev)
    alerts += det.flush()
    [a] = alerts
    assert a.source == "anomaly" and a.kind == "traffic_anomaly"
    assert a.src_ip == "203.0.113.50"
    assert {"ml", "anomaly"} <= a.tags
    assert a.severity >= Severity.MEDIUM
    info = a.enrichment["anomaly"]
    assert info["score"] >= info["threshold"]
    assert "puertos_destino" in a.message


def test_detector_no_puntua_ventanas_pequenas(model):
    det = AnomalyDetector(model)
    det.observe(_ev(0, dst_port=1))
    det.observe(_ev(1, dst_port=2))
    assert det.flush() == [] and det.scored == 0


def test_cooldown_evita_inundar(model):
    det = AnomalyDetector(model, cooldown=300)
    alerts = []
    for minute in range(3):                 # 3 escaneos seguidos, misma IP
        for i in range(40):
            alerts += det.observe(_ev(minute * 61 + i * 0.5, dst_port=1000 + i))
    alerts += det.flush()
    assert len(alerts) == 1


# ---------------------------------------------------------- persistencia

def test_guardar_y_cargar_firmado(model, tmp_path):
    d = str(tmp_path / "m")
    save_model(model, d)
    again = load_model(d)
    assert again is not None and again.threshold == model.threshold


def test_modelo_manipulado_no_carga(model, tmp_path):
    d = str(tmp_path / "m")
    save_model(model, d)
    p = os.path.join(d, MODEL_NAME + ".json")
    obj = json.load(open(p))
    obj["data"]["threshold"] = 0.999        # "envenenar": subir el umbral
    json.dump(obj, open(p, "w"))
    assert load_model(d) is None
    m, how = load_or_train(d)
    assert "AVISO" in how and m.threshold < 0.999


def test_primer_arranque_entrena_y_guarda(tmp_path):
    d = str(tmp_path / "nuevo")
    m, how = load_or_train(d)
    assert "primer arranque" in how
    assert load_model(d) is not None


def test_entrenar_desde_event_store(tmp_path):
    from centinel.storage.db import EventStore
    db = str(tmp_path / "c.db")
    store = EventStore(db)

    async def fill():
        for ev in synthetic_normal_events(hours=3):
            await store.save(ev)
        await store.save(ThreatEvent(ts=1, source="correlation",
                                     kind="alert", src_ip="6.6.6.6"))
    asyncio.run(fill())
    store.close()
    evs = events_from_db(db)
    assert evs and all(e.source != "correlation" for e in evs)
    assert evs == sorted(evs, key=lambda e: e.ts)
    m, rep = train_model(db)
    assert "event store" in rep.source
    assert m.data["trained_on"] == "event_store"


# ------------------------------------------------------------------ CLI

def test_cli_reentrena_y_sale(tmp_path, monkeypatch, capsys):
    import sys
    from centinel import app
    d = str(tmp_path / "m")
    monkeypatch.setattr(sys, "argv", ["centinel", "--anomaly-train",
                                      "--anomaly-dir", d])
    with pytest.raises(SystemExit) as e:
        app.main()
    assert e.value.code == 0
    out = capsys.readouterr().out
    assert "detectado: barrido lateral" in out
    assert load_model(d) is not None


def test_pipeline_publica_alerta_de_ia(tmp_path):
    from centinel import app
    args = app.build_parser().parse_args([
        "--anomaly", "--anomaly-dir", str(tmp_path / "m"),
        "--db", str(tmp_path / "c.db"), "--no-authlog"])
    c = app.Centinel(args)
    assert c.anomaly is not None

    async def run():
        out = c.bus_out.subscribe()
        task = asyncio.create_task(c._pipeline())
        await asyncio.sleep(0)
        for ev in synthetic_attack_events()["barrido lateral (sin regla)"]:
            await c.bus.publish(ev)
        await c.bus.publish(_ev(10**10, ip="8.8.8.8"))   # cierra la ventana
        seen = []
        for _ in range(300):                 # hasta ~3 s
            await asyncio.sleep(0.01)
            while not out.empty():
                seen.append(out.get_nowait())
            if any(e.source == "anomaly" for e in seen):
                break
        task.cancel()
        return seen
    seen = asyncio.run(run())
    c.store.close()
    alerts = [e for e in seen if e.source == "anomaly"]
    assert alerts and alerts[0].src_ip == "192.168.1.10"
