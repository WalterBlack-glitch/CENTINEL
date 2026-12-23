"""Tests de la capa de respuesta: quién se bloquea y quién nunca."""
from dataclasses import dataclass

from centinel.response.firewall import Firewall
from centinel.response.responder import Responder


@dataclass
class FakeActor:
    ip: str
    score: float


class FakeEngine:
    def __init__(self, actors):
        self._a = sorted(actors, key=lambda a: a.score, reverse=True)

    def get_actors(self):
        return list(self._a)


def _resp(actors, threshold=70.0, allowlist=None):
    fw = Firewall(mode="dry-run", allowlist=allowlist)
    return Responder(FakeEngine(actors), fw, threshold=threshold), fw


def test_solo_bloquea_por_encima_del_umbral():
    r, fw = _resp([FakeActor("45.33.32.156", 95), FakeActor("45.33.32.157", 40)])
    acciones = r.remediate()
    assert [a.ip for a in acciones] == ["45.33.32.156"]
    assert fw.blocked == {"45.33.32.156"}


def test_umbral_es_inclusivo():
    r, _ = _resp([FakeActor("45.33.32.156", 70.0)])
    assert len(r.remediate()) == 1


def test_remediate_es_idempotente():
    r, _ = _resp([FakeActor("45.33.32.156", 99)])
    r.remediate()
    segunda = r.remediate()
    assert not segunda[0].executed and "ya bloqueada" in segunda[0].detail


def test_nunca_bloquea_lan_aunque_el_score_sea_maximo():
    r, fw = _resp([FakeActor("192.168.1.20", 100)])
    a = r.remediate()[0]
    assert not a.executed and "privada" in a.detail
    assert not fw.blocked


def test_dry_run_por_defecto_no_ejecuta_comandos(monkeypatch):
    import subprocess
    llamado = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: llamado.append(a))
    r, _ = _resp([FakeActor("45.33.32.156", 99)])
    a = r.remediate()[0]
    assert a.executed and "DRY-RUN" in a.detail and not llamado


def test_priorities_descarta_score_cero():
    r, _ = _resp([FakeActor("45.33.32.156", 10), FakeActor("45.33.32.157", 0)])
    assert [a.ip for a in r.priorities()] == ["45.33.32.156"]


# ---- IPv4 vista como IPv6 (socket dual-stack) ----

def test_allowlist_cubre_la_forma_ipv4_mapeada():
    """Antes: '::ffff:<IP del admin>' se saltaba la allowlist y se bloqueaba."""
    fw = Firewall(mode="dry-run", allowlist=["45.33.32.156/32"])
    ok, detail = fw.block("::ffff:45.33.32.156")
    assert not ok and "allowlist" in detail


def test_lan_mapeada_sigue_protegida():
    fw = Firewall(mode="dry-run")
    ok, detail = fw.block("::ffff:192.168.1.10")
    assert not ok and "privada" in detail


def test_ipv4_mapeada_se_bloquea_como_ipv4():
    fw = Firewall(mode="dry-run")
    ok, _ = fw.block("::ffff:45.33.32.156")
    assert ok and fw.blocked == {"45.33.32.156"}
    assert fw.block("45.33.32.156") == (False, "ya bloqueada")
