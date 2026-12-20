"""Tests de security.safe_path / valid_iface (M-4: path traversal)."""
import os

import pytest

from centinel.security import layers_need_sustained_root, safe_path, valid_iface


def test_normaliza_rutas_relativas(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert safe_path("a/../b.log") == str(tmp_path / "b.log")


def test_rechaza_salir_de_la_base_con_dotdot(tmp_path):
    base = tmp_path / "logs"
    base.mkdir()
    with pytest.raises(SystemExit):
        safe_path(str(base / ".." / "secreto"), base=str(base))


def test_base_con_prefijo_parecido_no_cuela(tmp_path):
    """/var/log-evil no está dentro de /var/log aunque empiece igual."""
    (tmp_path / "log").mkdir()
    (tmp_path / "log-evil").mkdir()
    with pytest.raises(SystemExit):
        safe_path(str(tmp_path / "log-evil" / "x"), base=str(tmp_path / "log"))


@pytest.mark.skipif(os.name != "posix", reason="symlinks POSIX")
def test_symlink_que_sale_de_la_base_se_rechaza(tmp_path):
    base = tmp_path / "logs"
    base.mkdir()
    (base / "trampa").symlink_to("/etc")
    with pytest.raises(SystemExit):
        safe_path(str(base / "trampa" / "passwd"), base=str(base))


def test_must_exist(tmp_path):
    f = tmp_path / "auth.log"
    f.write_text("")
    assert safe_path(str(f), must_exist=True) == str(f.resolve())
    with pytest.raises(SystemExit):
        safe_path(str(tmp_path / "no.log"), must_exist=True)
    with pytest.raises(SystemExit):
        safe_path(str(tmp_path), must_exist=True)      # directorio, no archivo


def test_valid_iface_vacia_es_none():
    assert valid_iface(None) is None and valid_iface("") is None


@pytest.mark.skipif(not os.path.isdir("/sys/class/net"), reason="sin sysfs")
def test_valid_iface_rechaza_inyeccion():
    with pytest.raises(SystemExit):
        valid_iface("eth0; rm -rf /")


def test_capas_que_necesitan_root():
    class A:
        sniff = True; dnswatch = False; respond_live = False
    assert any("--sniff" in x for x in layers_need_sustained_root(A()))
    assert layers_need_sustained_root(object()) == []
