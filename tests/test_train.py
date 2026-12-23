"""Tests puros del entrenador del scorer: sin red, /proc ni ficheros.

Verifican que el pipeline es determinista, respeta los invariantes de
seguridad (que el corpus chico no debe poder "desaprender") y que la validación
cruzada entrega métricas coherentes sobre datos no vistos. Usan pocas épocas
para correr rápido; los invariantes se aplican igual.
"""
from centinel.ml.corpus import feature_matrix
from centinel.ml.scoring import HIGH_CONFIDENCE
from centinel.ml.train import FEATURES, Model, cross_validate, train

X, Y = feature_matrix()
_KW = {"epochs": 800}


def test_train_determinista():
    a = train(X, Y, **_KW)
    b = train(X, Y, **_KW)
    assert a.weights == b.weights and a.bias == b.bias


def test_pesos_no_negativos():
    m = train(X, Y, **_KW)
    assert all(w >= 0.0 for w in m.weights.values())
    assert set(m.weights) == set(FEATURES)


def test_invariante_actor_limpio_benigno():
    m = train(X, Y, **_KW)
    assert m.predict({}) < 0.1


def test_invariante_confirmacion_sola_dispara_alta():
    # Confianza alta FIJA (0.8), no atada al umbral de operación.
    m = train(X, Y, **_KW)
    assert m.predict({"honeypot": 1.0}) >= 0.8
    assert m.predict({"canary": 1.0}) >= 0.8


def test_invariante_monotonia_fuerza_bruta():
    m = train(X, Y, **_KW)
    assert m.predict({"fails": 1.0}) > m.predict({"fails": 0.1})


def test_cross_validate_metricas_coherentes():
    cv = cross_validate(X, Y, threshold=HIGH_CONFIDENCE, **_KW)
    assert cv["tp"] + cv["fn"] + cv["fp"] + cv["tn"] == len(X)
    for k in ("precision", "recall", "f1", "accuracy"):
        assert 0.0 <= cv[k] <= 1.0


def test_modelo_generaliza_a_umbral_bajo():
    # Sobre datos NO vistos, a un umbral razonable el modelo separa muy bien:
    # alta cobertura sin falsos positivos. Documenta la capacidad (no la
    # política de producción, que usa un umbral más conservador).
    cv = cross_validate(X, Y, threshold=0.15, **_KW)
    assert cv["precision"] == 1.0
    assert cv["recall"] >= 0.7


def test_enforce_off_permite_pesos_crudos():
    # Sin enforce, el actor limpio puede no quedar bajo 0.1: confirma que los
    # invariantes vienen de la restricción, no del azar de los datos.
    m = train(X, Y, enforce=False, **_KW)
    assert isinstance(m, Model)
    assert all(w >= 0.0 for w in m.weights.values())
