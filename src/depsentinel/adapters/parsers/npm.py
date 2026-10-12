"""npm: ``package-lock.json``/``npm-shrinkwrap.json`` (lockfileVersion 1, 2 y 3) y ``package.json``."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from typing import Any

from depsentinel.adapters.parsers.registry import basename
from depsentinel.application.errors import ManifestParseError
from depsentinel.domain.errors import DomainError
from depsentinel.domain.model import Dependency, Ecosystem, Manifest, ManifestKind

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_EXACT_SPEC_RE = re.compile(r"^(?:=|v)?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$")
_NON_REGISTRY = ("file:", "link:", "git", "github:", "http:", "https:", "workspace:", "portal:", "npm:")
_PROD_SECTIONS = ("dependencies", "optionalDependencies")


def _json(path: str, text: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestParseError(path, f"JSON no válido ({exc.msg}, línea {exc.lineno})") from None
    if not isinstance(data, dict):
        raise ManifestParseError(path, "se esperaba un objeto JSON")
    return data


class PackageLockParser:
    ecosystem = Ecosystem.NPM

    def matches(self, path: str) -> bool:
        return basename(path) in ("package-lock.json", "npm-shrinkwrap.json")

    def parse(self, path: str, text: str) -> Manifest:
        data = _json(path, text)
        if isinstance(data.get("packages"), dict):
            entries = list(self._v2(data["packages"]))
        else:
            entries = list(self._v1(data.get("dependencies") or {}, depth=0))
        seen: set[tuple[str, str]] = set()
        deps: list[Dependency] = []
        warnings: list[str] = []
        for name, version, direct, dev in entries:
            if (name, version) in seen:
                continue
            seen.add((name, version))
            if not _SEMVER_RE.match(version):
                warnings.append(f"{name}: versión no auditable ({version[:60]})")
                continue
            try:
                deps.append(Dependency(Ecosystem.NPM, name, version, version, path, direct=direct, dev=dev))
            except DomainError as exc:
                warnings.append(str(exc))
        return Manifest(path, Ecosystem.NPM, ManifestKind.LOCKFILE, tuple(deps), tuple(warnings))

    @staticmethod
    def _v2(packages: Mapping[str, Any]) -> Iterator[tuple[str, str, bool, bool]]:
        root = packages.get("") or {}
        direct_names = {
            name
            for section in ("dependencies", "devDependencies", "optionalDependencies")
            for name in (root.get(section) or {})
        }
        for key, entry in packages.items():
            if not key or not isinstance(entry, dict) or entry.get("link") or "node_modules/" not in key:
                continue
            name = entry.get("name") or key.rsplit("node_modules/", 1)[-1]
            version = entry.get("version")
            if not isinstance(version, str) or not isinstance(name, str):
                continue
            top_level = key == f"node_modules/{name}"
            yield name, version, top_level and name in direct_names, bool(entry.get("dev"))

    def _v1(self, dependencies: Mapping[str, Any], depth: int) -> Iterator[tuple[str, str, bool, bool]]:
        for name, entry in dependencies.items():
            if not isinstance(entry, dict):
                continue
            version = entry.get("version")
            if isinstance(version, str):
                # El formato v1 no indica qué es directo; se aproxima con el primer nivel del árbol.
                yield name, version, depth == 0, bool(entry.get("dev"))
            yield from self._v1(entry.get("dependencies") or {}, depth + 1)


class PackageJsonParser:
    ecosystem = Ecosystem.NPM

    def matches(self, path: str) -> bool:
        return basename(path) == "package.json"

    def parse(self, path: str, text: str) -> Manifest:
        data = _json(path, text)
        deps: list[Dependency] = []
        warnings: list[str] = []
        sections = [(s, False) for s in _PROD_SECTIONS] + [("devDependencies", True)]
        for section, dev in sections:
            table = data.get(section)
            if not isinstance(table, dict):
                continue
            for name, spec in table.items():
                if not isinstance(spec, str) or spec.strip().lower().startswith(_NON_REGISTRY):
                    warnings.append(f"{name}: dependencia fuera del registro npm, no auditable")
                    continue
                exact = _EXACT_SPEC_RE.match(spec.strip())
                try:
                    deps.append(
                        Dependency(Ecosystem.NPM, name, exact.group(1) if exact else None, spec.strip(), path, dev=dev)
                    )
                except DomainError as exc:
                    warnings.append(str(exc))
        return Manifest(path, Ecosystem.NPM, ManifestKind.MANIFEST, tuple(deps), tuple(warnings))
