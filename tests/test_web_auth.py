"""Autenticación del dashboard web.

Antes: en 127.0.0.1 el dashboard no pedía token, así que cualquier página web
abierta en tu navegador podía hacer POST a /api/block (CSRF) y /ws no exigía
token nunca. Ahora el token es obligatorio en todo, también en loopback.

La primera parte prueba la regla pura (corre siempre). La segunda levanta la
app con TestClient y corre donde estén fastapi y httpx (job `extras` del CI).
"""
import pytest

from centinel.presentation.web import auth_ok

TOK = "s3creto-de-prueba"


# ---------------------------------------------------------------- regla pura
def test_raiz_html_abierta():
    assert auth_ok(TOK, "/")


@pytest.mark.parametrize("path", ["/api/actors", "/api/stats", "/api/block",
                                  "/api/blocked", "/api/clusters", "/ws"])
def test_sin_token_se_rechaza_todo_lo_demas(path):
    assert not auth_ok(TOK, path)


def test_bearer_correcto_pasa():
    assert auth_ok(TOK, "/api/block", f"Bearer {TOK}")


@pytest.mark.parametrize("cabecera", [f"Bearer {TOK}x", "Bearer ", TOK,
                                      f"Basic {TOK}", f"bearer {TOK}"])
def test_bearer_incorrecto_o_mal_formado(cabecera):
    assert not auth_ok(TOK, "/api/block", cabecera)


def test_token_en_url_solo_vale_para_websocket():
    assert auth_ok(TOK, "/ws", query_token=TOK)
    assert not auth_ok(TOK, "/api/block", query_token=TOK)
    assert not auth_ok(TOK, "/api/actors", query_token=TOK)


def test_token_vacio_nunca_autentica():
    assert not auth_ok("", "/api/actors", "Bearer ")
    assert not auth_ok("", "/ws", query_token="")
