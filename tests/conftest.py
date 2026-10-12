"""Configuración común de pytest.

Los tests asíncronos usan el plugin de anyio (el mismo runtime que el SDK de MCP): se marcan automáticamente.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Iterator

import pytest

from tests.factories import Harness, build_harness


@pytest.hookimpl(tryfirst=True)
def pytest_pycollect_makeitem(collector: pytest.Collector, name: str, obj: object) -> None:
    """Marca las corrutinas de test con ``anyio`` ANTES de parametrizarlas (marcar después rompe la
    combinación de ``anyio_backend`` con ``@pytest.mark.parametrize``)."""
    if name.startswith("test") and inspect.iscoroutinefunction(obj):
        pytest.mark.anyio(obj)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(autouse=True)
def _restore_logging() -> Iterator[None]:
    """La CLI reconfigura el logging raíz; se restaura para no contaminar otros tests."""
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield
    root.handlers[:] = handlers
    root.setLevel(level)


@pytest.fixture
def harness() -> Harness:
    return build_harness()
