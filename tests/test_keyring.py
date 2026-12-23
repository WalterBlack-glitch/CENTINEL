"""Tests de keyring.load_or_create_key: la clave HMAC de la cadena
tamper-evident y de las baselines. Si esto falla, un atacante con acceso al
disco puede leer o sustituir la clave y falsificar el log."""
import os
import stat

import pytest

from centinel.keyring import load_or_create_key

posix_only = pytest.mark.skipif(os.name != "posix", reason="perms/symlinks POSIX")


def test_crea_clave_del_tamano_pedido(tmp_path):
    k = load_or_create_key(str(tmp_path / "k"), size=32)
    assert isinstance(k, bytes) and len(k) == 32


def test_la_clave_persiste_entre_llamadas(tmp_path):
    p = str(tmp_path / "k")
    assert load_or_create_key(p) == load_or_create_key(p)


def test_claves_distintas_en_rutas_distintas(tmp_path):
    assert load_or_create_key(str(tmp_path / "a")) != \
        load_or_create_key(str(tmp_path / "b"))


@posix_only
def test_fichero_creado_con_permisos_0600(tmp_path):
    p = tmp_path / "k"
    load_or_create_key(str(p))
    assert stat.S_IMODE(p.stat().st_mode) == 0o600


def test_clave_existente_suficiente_se_respeta(tmp_path):
    p = tmp_path / "k"
    p.write_bytes(b"x" * 40)
    assert load_or_create_key(str(p), size=32) == b"x" * 40


@posix_only
def test_symlink_no_se_sigue_ni_se_sobrescribe_el_destino(tmp_path):
    """Un atacante cambia la clave por un symlink a un fichero del sistema:
    ni se lee su contenido como clave ni se trunca el destino."""
    victima = tmp_path / "passwd"
    victima.write_text("root:x:0:0::/root:/bin/bash\n" * 4)
    original = victima.read_bytes()
    enlace = tmp_path / "k"
    enlace.symlink_to(victima)
    k = load_or_create_key(str(enlace))
    assert k != original
    assert len(k) == 32                  # clave efímera en RAM
    assert victima.read_bytes() == original


def test_directorio_inexistente_devuelve_clave_efimera(tmp_path):
    p = str(tmp_path / "no" / "existe" / "k")
    k = load_or_create_key(p)
    assert len(k) == 32
    assert not os.path.exists(p)
