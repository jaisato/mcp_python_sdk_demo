"""PyPI: ``requirements*.txt``, ``pyproject.toml`` (PEP 621/735, Poetry), ``uv.lock`` y ``poetry.lock``."""

from __future__ import annotations

import re
import tomllib
from collections import deque
from collections.abc import Iterable, Mapping
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement

from depsentinel.adapters.parsers.registry import basename
from depsentinel.application.errors import ManifestParseError
from depsentinel.domain.errors import DomainError
from depsentinel.domain.model import Dependency, Ecosystem, Manifest, ManifestKind

_REQUIREMENTS_RE = re.compile(r"^requirements([-_.][\w.-]+)?\.txt$", re.IGNORECASE)
_DEV_HINT_RE = re.compile(r"(^|[-_./])(dev|test|tests|testing|lint|docs|ci)([-_./]|$)", re.IGNORECASE)
_EXACT_VERSION_RE = re.compile(r"^[A-Za-z0-9.+!_-]+$")
_POETRY_EXACT_RE = re.compile(r"^=?=?\s*(\d+(\.\d+)*([a-zA-Z0-9.+!-]*)?)$")


def _pinned_version(requirement: Requirement) -> str | None:
    specs = list(requirement.specifier)
    if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
        version = specs[0].version
        return version if _EXACT_VERSION_RE.match(version) else None
    return None


def _from_pep508(text: str, path: str, *, dev: bool, direct: bool = True) -> Dependency:
    requirement = Requirement(text)
    if requirement.url:
        raise InvalidRequirement("referencia directa (URL) no auditable")
    return Dependency(
        ecosystem=Ecosystem.PYPI,
        name=requirement.name,
        version=_pinned_version(requirement),
        requirement=str(requirement.specifier),
        manifest=path,
        direct=direct,
        dev=dev,
    )


def _toml(path: str, text: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ManifestParseError(path, f"TOML no válido ({exc})") from None


class RequirementsParser:
    ecosystem = Ecosystem.PYPI

    def matches(self, path: str) -> bool:
        name = basename(path)
        if _REQUIREMENTS_RE.match(name):
            return True
        parent = path.rsplit("/", 2)[-2] if path.count("/") >= 1 else ""
        return parent.lower() == "requirements" and name.lower().endswith(".txt")

    @staticmethod
    def _logical_lines(text: str) -> Iterable[str]:
        buffer = ""
        for raw in text.splitlines():
            line = raw.rstrip()
            if line.endswith("\\"):
                buffer += line[:-1] + " "
                continue
            yield buffer + line
            buffer = ""
        if buffer:
            yield buffer

    def parse(self, path: str, text: str) -> Manifest:
        # requirements-dev.txt, requirements_test.txt o requirements/lint.txt se consideran de desarrollo.
        stem = basename(path).lower().removesuffix(".txt").removeprefix("requirements")
        dev = bool(_DEV_HINT_RE.search(stem))
        dependencies: list[Dependency] = []
        warnings: list[str] = []
        for line in self._logical_lines(text):
            content = re.split(r"(^|\s)#", line, maxsplit=1)[0].strip()
            if not content or content.startswith("-"):
                continue
            content = re.split(r"\s--?[a-z]", content, maxsplit=1)[0].strip()
            if re.match(r"^(git\+|hg\+|svn\+|bzr\+|https?://|file:|\.|/)", content):
                warnings.append(f"se omite una referencia no auditable: {content[:80]}")
                continue
            try:
                dependencies.append(_from_pep508(content, path, dev=dev))
            except (InvalidRequirement, DomainError) as exc:
                warnings.append(f"línea ignorada ({exc}): {content[:80]}")
        all_pinned = bool(dependencies) and all(d.pinned for d in dependencies)
        kind = ManifestKind.LOCKFILE if all_pinned else ManifestKind.MANIFEST
        return Manifest(path, Ecosystem.PYPI, kind, tuple(dependencies), tuple(warnings))


class PyprojectParser:
    ecosystem = Ecosystem.PYPI

    def matches(self, path: str) -> bool:
        return basename(path) == "pyproject.toml"

    def parse(self, path: str, text: str) -> Manifest:
        data = _toml(path, text)
        deps: list[Dependency] = []
        warnings: list[str] = []

        def add_pep508(items: object, dev: bool) -> None:
            for item in items if isinstance(items, list) else ():
                if not isinstance(item, str):
                    continue  # {include-group = "..."} de PEP 735
                try:
                    deps.append(_from_pep508(item, path, dev=dev))
                except (InvalidRequirement, DomainError) as exc:
                    warnings.append(f"dependencia ignorada ({exc}): {item[:80]}")

        project = data.get("project") or {}
        add_pep508(project.get("dependencies"), dev=False)
        for extra in (project.get("optional-dependencies") or {}).values():
            add_pep508(extra, dev=False)
        for group in (data.get("dependency-groups") or {}).values():
            add_pep508(group, dev=True)
        tool = data.get("tool") or {}
        add_pep508((tool.get("uv") or {}).get("dev-dependencies"), dev=True)

        poetry = tool.get("poetry") or {}
        self._poetry(poetry.get("dependencies"), path, deps, dev=False)
        self._poetry(poetry.get("dev-dependencies"), path, deps, dev=True)
        for group in (poetry.get("group") or {}).values():
            if isinstance(group, dict):
                self._poetry(group.get("dependencies"), path, deps, dev=True)
        return Manifest(path, Ecosystem.PYPI, ManifestKind.MANIFEST, tuple(deps), tuple(warnings))

    @staticmethod
    def _poetry(table: object, path: str, deps: list[Dependency], *, dev: bool) -> None:
        if not isinstance(table, Mapping):
            return
        for name, spec in table.items():
            if name.lower() == "python":
                continue
            constraint = spec.get("version") if isinstance(spec, Mapping) else spec
            if isinstance(spec, Mapping) and any(k in spec for k in ("git", "path", "url")):
                continue
            constraint = constraint if isinstance(constraint, str) else ""
            exact = _POETRY_EXACT_RE.match(constraint.strip())
            deps.append(
                Dependency(
                    ecosystem=Ecosystem.PYPI,
                    name=name,
                    version=exact.group(1) if exact else None,
                    requirement=constraint,
                    manifest=path,
                    dev=dev,
                )
            )


def _source_is_registry(source: object) -> bool:
    return isinstance(source, Mapping) and "registry" in source


class UvLockParser:
    """``uv.lock``: se recorre el grafo desde el proyecto raíz para distinguir directas, transitivas y de dev."""

    ecosystem = Ecosystem.PYPI

    def matches(self, path: str) -> bool:
        return basename(path) == "uv.lock"

    def parse(self, path: str, text: str) -> Manifest:
        data = _toml(path, text)
        packages = [p for p in data.get("package") or () if isinstance(p, dict) and isinstance(p.get("name"), str)]
        by_name: dict[str, list[dict[str, Any]]] = {}
        for package in packages:
            by_name.setdefault(package["name"].lower(), []).append(package)
        roots = [
            p for p in packages if isinstance(p.get("source"), Mapping) and {"editable", "virtual"} & set(p["source"])
        ]

        def names(entries: Any) -> list[str]:
            return [
                e["name"].lower() for e in entries or () if isinstance(e, Mapping) and isinstance(e.get("name"), str)
            ]

        prod_direct: set[str] = set()
        dev_direct: set[str] = set()
        for root in roots:
            prod_direct.update(names(root.get("dependencies")))
            for extra in (root.get("optional-dependencies") or {}).values():
                prod_direct.update(names(extra))
            for group in (root.get("dev-dependencies") or {}).values():
                dev_direct.update(names(group))

        def reachable(start: Iterable[str]) -> set[str]:
            seen: set[str] = set()
            queue = deque(start)
            while queue:
                name = queue.popleft()
                if name in seen:
                    continue
                seen.add(name)
                for package in by_name.get(name, ()):
                    queue.extend(names(package.get("dependencies")))
                    for extra in (package.get("optional-dependencies") or {}).values():
                        queue.extend(names(extra))
            return seen

        prod = reachable(prod_direct) if roots else set(by_name)
        root_names = {r["name"].lower() for r in roots}
        deps: list[Dependency] = []
        for package in packages:
            name = package["name"].lower()
            version = package.get("version")
            if name in root_names or not isinstance(version, str) or not _source_is_registry(package.get("source")):
                continue
            deps.append(
                Dependency(
                    ecosystem=Ecosystem.PYPI,
                    name=package["name"],
                    version=version,
                    requirement=f"=={version}",
                    manifest=path,
                    direct=name in prod_direct or name in dev_direct,
                    dev=name not in prod,
                )
            )
        return Manifest(path, Ecosystem.PYPI, ManifestKind.LOCKFILE, tuple(deps))


class PoetryLockParser:
    ecosystem = Ecosystem.PYPI

    def matches(self, path: str) -> bool:
        return basename(path) == "poetry.lock"

    def parse(self, path: str, text: str) -> Manifest:
        data = _toml(path, text)
        deps: list[Dependency] = []
        for package in data.get("package") or ():
            if not isinstance(package, dict):
                continue
            name, version = package.get("name"), package.get("version")
            source_type = (package.get("source") or {}).get("type")
            if (
                not isinstance(name, str)
                or not isinstance(version, str)
                or source_type in {"git", "directory", "file", "url"}
            ):
                continue
            groups = package.get("groups")
            dev = package.get("category") == "dev" or (isinstance(groups, list) and "main" not in groups)
            deps.append(
                Dependency(
                    ecosystem=Ecosystem.PYPI,
                    name=name,
                    version=version,
                    requirement=f"=={version}",
                    manifest=path,
                    direct=False,
                    dev=dev,
                )
            )
        return Manifest(path, Ecosystem.PYPI, ManifestKind.LOCKFILE, tuple(deps))
