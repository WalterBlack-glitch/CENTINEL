"""Dashboard web real con TestClient: el token se exige en todo, también desde
127.0.0.1, y en el WebSocket. Corre donde estén fastapi y httpx (job `extras`
del CI); sin ellos se salta."""
import pytest

TOK = "s3creto-de-prueba"

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from centinel.core import EventBus  # noqa: E402
from centinel.correlation.engine import CorrelationEngine  # noqa: E402
from centinel.presentation.web import WebDashboard  # noqa: E402
from centinel.response.firewall import Firewall  # noqa: E402
from centinel.response.responder import Responder  # noqa: E402


def _app(token=TOK):
    bus = EventBus()
    eng = CorrelationEngine(bus)
    resp = Responder(eng, Firewall(mode="dry-run"))
    dash = WebDashboard(bus, eng, host="127.0.0.1", responder=resp,
                        auth_token=token)
    # TestClient se presenta como "testclient"; el bloqueo solo se acepta
    # desde loopback, así que simulamos el peer local.
    try:
        c = TestClient(dash._build_app(), client=("127.0.0.1", 50000))
    except TypeError:  # starlette sin el parámetro client=
        pytest.skip("TestClient no permite fijar el peer en esta versión")
    return dash, c


def test_loopback_sin_token_ya_no_puede_bloquear():
    _, c = _app()
    r = c.post("/api/block", json={"ip": "45.33.32.156"})
    assert r.status_code == 401


def test_post_tipo_csrf_con_text_plain_rechazado():
    _, c = _app()
    r = c.post("/api/block", content='{"ip":"45.33.32.156"}',
               headers={"Content-Type": "text/plain",
                        "Origin": "https://malo.example"})
    assert r.status_code == 401


def test_con_token_si_bloquea():
    dash, c = _app()
    r = c.post("/api/block", json={"ip": "45.33.32.156"},
               headers={"Authorization": f"Bearer {TOK}"})
    assert r.status_code == 200 and r.json()["ok"]
    assert "45.33.32.156" in dash.responder.fw.blocked


def test_lectura_tambien_exige_token():
    _, c = _app()
    assert c.get("/api/actors").status_code == 401
    assert c.get("/api/actors", params={"token": TOK}).status_code == 401
    assert c.get("/api/actors",
                 headers={"Authorization": f"Bearer {TOK}"}).status_code == 200


def test_html_sigue_abierto():
    _, c = _app()
    r = c.get("/")
    assert r.status_code == 200 and "Authorization" in r.text


def test_websocket_sin_token_se_cierra():
    _, c = _app()
    with pytest.raises(WebSocketDisconnect):
        with c.websocket_connect("/ws") as ws:
            ws.receive_text()


def test_websocket_con_token_conecta():
    _, c = _app()
    with c.websocket_connect(f"/ws?token={TOK}"):
        pass


def test_sin_token_configurado_se_genera_uno():
    bus = EventBus()
    dash = WebDashboard(bus, CorrelationEngine(bus), host="127.0.0.1")
    assert dash.auth_token and len(dash.auth_token) >= 32
