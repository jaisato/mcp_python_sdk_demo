"""Registro de parsers: decide qué ficheros son manifiestos y delega en el parser de su formato."""

from __future__ import annotations

import posixpath
from collections.abc import Sequence
from typing import Protocol

from depsentinel.application.errors import ManifestParseError
from depsentinel.domain.model import Ecosystem, Manifest

# Directorios que nunca contienen manifiestos del proyecto (dependencias instaladas, vendorizadas o fixtures de
# tests con manifiestos vulnerables a propósito).
EXCLUDED_DIRS = frozenset(
    {
        "node_modules",
        "vendor",
        ".git",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        "__pycache__",
        "site-packages",
        "testdata",
        "fixtures",
    }
)


class FormatParser(Protocol):
    ecosystem: Ecosystem

    def matches(self, path: str) -> bool: ...

    def parse(self, path: str, text: str) -> Manifest: ...


class ParserRegistry:
    def __init__(self, parsers: Sequence[FormatParser]) -> None:
        self._parsers = tuple(parsers)

    def _parser_for(self, path: str) -> FormatParser | None:
        normalized = path.replace("\\", "/").lstrip("/")
        parts = normalized.split("/")
        if any(part in EXCLUDED_DIRS for part in parts[:-1]):
            return None
        return next((p for p in self._parsers if p.matches(normalized)), None)

    def is_manifest(self, path: str) -> bool:
        return self._parser_for(path) is not None

    def parse(self, path: str, content: bytes) -> Manifest:
        parser = self._parser_for(path)
        if parser is None:
            raise ManifestParseError(path, "formato no soportado")
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ManifestParseError(path, "no es texto UTF-8") from None
        return parser.parse(path, text)


def basename(path: str) -> str:
    return posixpath.basename(path)
