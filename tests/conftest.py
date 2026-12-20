"""Ajustes comunes de la suite.

Si pytest-asyncio no está instalado (p. ej. `pip install -e .` sin el extra
`[test]`), los tests `async def` fallaban con "async def functions are not
natively supported". Este gancho los ejecuta con `asyncio.run` en ese caso, así
la suite completa corre igual con o sin el plugin. Con el plugin presente no
hace nada y manda pytest-asyncio.
"""
from __future__ import annotations

import asyncio
import inspect

import pytest

try:  # pragma: no cover - depende del entorno
    import pytest_asyncio  # noqa: F401
    _HAS_PLUGIN = True
except ImportError:
    _HAS_PLUGIN = False


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "asyncio: test asíncrono (lo ejecuta pytest-asyncio o conftest)")


@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem):
    if _HAS_PLUGIN or not inspect.iscoroutinefunction(pyfuncitem.obj):
        return None
    names = pyfuncitem._fixtureinfo.argnames
    kwargs = {n: pyfuncitem.funcargs[n] for n in names}
    asyncio.run(pyfuncitem.obj(**kwargs))
    return True
