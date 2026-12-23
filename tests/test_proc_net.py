"""Tests del parser de /proc/net/tcp(6) que usan netwatch y beacon."""
import pytest

from centinel.collectors import _proc_net as pn


@pytest.mark.parametrize("hexaddr, esperado", [
    ("0100007F:0016", ("127.0.0.1", 22)),          # little-endian por bytes
    ("08080808:01BB", ("8.8.8.8", 443)),
    ("00000000000000000000000001000000:0050", ("::1", 80)),
    ("0000000000000000FFFF00000100007F:0050", ("::ffff:127.0.0.1", 80)),
])
def test_parse_hex_addr(hexaddr, esperado):
    assert pn.parse_hex_addr(hexaddr) == esperado


@pytest.mark.parametrize("basura", ["", "zz:01", "0100007F", "0100:0016",
                                    "0100007F:xyz", "a:b:c"])
def test_parse_hex_addr_basura_devuelve_none(basura):
    assert pn.parse_hex_addr(basura) is None


@pytest.mark.parametrize("ip, externa", [
    ("8.8.8.8", True),
    ("2606:4700:4700::1111", True),
    ("10.0.0.5", False), ("192.168.1.1", False), ("127.0.0.1", False),
    ("169.254.1.1", False), ("224.0.0.1", False), ("0.0.0.0", False),
    ("::1", False), ("fe80::1", False), ("no-es-ip", False),
    # IPv4 vista por un socket dual-stack: debe clasificarse como su IPv4.
    ("::ffff:10.0.0.5", False), ("::ffff:127.0.0.1", False),
    ("::ffff:8.8.8.8", True),
])
def test_is_external_ip(ip, externa):
    assert pn.is_external_ip(ip) is externa


def test_established_remote_ips_filtra_estado_y_lan(tmp_path, monkeypatch):
    tcp = tmp_path / "tcp"
    tcp.write_text(
        "  sl  local_address rem_address   st\n"
        "   0: 0100007F:0016 08080808:01BB 01\n"     # ESTABLISHED externa
        "   1: 0100007F:0016 0101A8C0:01BB 01\n"     # LAN -> fuera
        "   2: 0100007F:0016 01010101:01BB 0A\n"     # LISTEN -> fuera
        "   3: corrupta\n")
    real_open = open

    def fake_open(path, *a, **k):
        if path == "/proc/net/tcp":
            return real_open(tcp, *a, **k)
        raise OSError("sin tcp6")
    monkeypatch.setattr("builtins.open", fake_open)
    assert pn.established_remote_ips() == {"8.8.8.8"}


def test_established_remote_ips_respeta_el_tope(tmp_path, monkeypatch):
    tcp = tmp_path / "tcp"
    filas = "".join(f"  {i}: 0100007F:0016 0{i % 9 + 1}080808:01BB 01\n"
                    for i in range(50))
    tcp.write_text("cabecera\n" + filas)
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: real_open(tcp, *a, **k)
                        if p == "/proc/net/tcp" else (_ for _ in ()).throw(OSError()))
    assert len(pn.established_remote_ips(max_conns=3)) <= 3
