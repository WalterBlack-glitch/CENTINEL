"""Tests puros del corpus y del banco de pruebas: sin red, /proc ni ficheros.

Comprueban (a) que el corpus está sano y es aprendible, (b) que la matemática
de métricas es correcta, y (c) que el harness clasifica como se espera en casos
obvios. NO fijan los números exactos del scorer actual (sus pesos se van a
reentrenar); fijan propiedades del instrumento de medición.
"""
from centinel.ml import corpus
from centinel.ml.benchmark import (
    Metrics, evaluate, misclassified, report, sweep_thresholds,
)


# --- Corpus ---------------------------------------------------------------

def test_corpus_tiene_ambas_clases():
    c = corpus.counts()
    assert c["total"] == len(corpus.CORPUS)
    assert c["maliciosos"] > 0 and c["benignos"] > 0
    assert c["maliciosos"] + c["benignos"] == c["total"]


def test_corpus_etiquetas_validas_y_nombres_unicos():
    assert all(s.label in (0, 1) for s in corpus.CORPUS)
    nombres = [s.name for s in corpus.CORPUS]
    assert len(nombres) == len(set(nombres)), "hay escenarios duplicados"


def test_corpus_suficientes_muestras():
    # Para entrenar ~11 pesos sin sobreajustar hace falta un mínimo decente.
    assert len(corpus.CORPUS) >= 30


def test_feature_matrix_alineada_y_en_rango():
    X, y = corpus.feature_matrix()
    assert len(X) == len(y) == len(corpus.CORPUS)
    for fila in X:
        assert all(0.0 <= v <= 1.0 for v in fila.values())


# --- Métricas (matemática pura, sin scorer) -------------------------------

def test_metrics_matematica_conocida():
    m = Metrics(threshold=0.5, tp=8, fp=2, tn=9, fn=1)
    assert m.total == 20
    assert m.precision == 0.8          # 8/10
    assert m.recall == 0.8889          # 8/9
    assert m.specificity == 0.8182     # 9/11
    assert m.accuracy == 0.85          # 17/20
    assert m.f1 == 0.8421              # 2*.8*.8889/(.8+.8889)


def test_metrics_division_por_cero_segura():
    vacio = Metrics(threshold=0.5, tp=0, fp=0, tn=0, fn=0)
    assert vacio.precision == 0.0
    assert vacio.recall == 0.0
    assert vacio.f1 == 0.0
    assert vacio.accuracy == 0.0


# --- Harness sobre el scorer real -----------------------------------------

def test_evaluate_cuenta_todo_el_corpus():
    m = evaluate()
    assert m.total == len(corpus.CORPUS)
    assert m.tp + m.fn == corpus.counts()["maliciosos"]
    assert m.tn + m.fp == corpus.counts()["benignos"]


def test_casos_obvios_bien_clasificados():
    # Un canary confirmado es malicioso; un actor limpio es benigno.
    canary = next(s for s in corpus.CORPUS if "canary" in s.name)
    limpio = next(s for s in corpus.CORPUS if "limpio" in s.name)
    sub = (canary, limpio)
    m = evaluate(sub, threshold=0.8)
    assert m.tp == 1 and m.fp == 0 and m.tn == 1 and m.fn == 0


def test_corpus_es_aprendible():
    # Existe un umbral que separa bien: condición para que entrenar valga.
    best, grid = sweep_thresholds()
    assert len(grid) > 1
    assert 0.0 <= best.threshold <= 1.0
    assert best.f1 >= 0.8


def test_misclassified_coincide_con_la_confusion():
    m = evaluate()
    bad = misclassified()
    assert len(bad) == m.fp + m.fn


def test_report_es_texto_no_vacio():
    txt = report()
    assert isinstance(txt, str) and "Banco de pruebas" in txt
