"""Ensamblado del registro de parsers con todos los formatos soportados."""

from __future__ import annotations

from depsentinel.adapters.parsers.golang import GoModParser
from depsentinel.adapters.parsers.npm import PackageJsonParser, PackageLockParser
from depsentinel.adapters.parsers.pypi import PoetryLockParser, PyprojectParser, RequirementsParser, UvLockParser
from depsentinel.adapters.parsers.registry import ParserRegistry

SUPPORTED_FORMATS = (
    "requirements*.txt",
    "requirements/*.txt",
    "pyproject.toml",
    "uv.lock",
    "poetry.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "package.json",
    "go.mod",
)


def default_registry() -> ParserRegistry:
    return ParserRegistry(
        [
            RequirementsParser(),
            PyprojectParser(),
            UvLockParser(),
            PoetryLockParser(),
            PackageLockParser(),
            PackageJsonParser(),
            GoModParser(),
        ]
    )
