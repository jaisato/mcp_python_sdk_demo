"""Go: ``go.mod``. Con MVS cada requisito es una versión exacta, así que ``go.mod`` actúa como lockfile."""

from __future__ import annotations

import re

from depsentinel.adapters.parsers.registry import basename
from depsentinel.domain.errors import DomainError
from depsentinel.domain.model import Dependency, Ecosystem, Manifest, ManifestKind

_VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")
_BLOCK_START_RE = re.compile(r"^(require|replace|exclude|retract|tool|godebug)\s*\($")


class GoModParser:
    ecosystem = Ecosystem.GO

    def matches(self, path: str) -> bool:
        return basename(path) == "go.mod"

    def parse(self, path: str, text: str) -> Manifest:
        requires: list[tuple[str, str, bool]] = []
        replaces: dict[str, tuple[str, str | None] | None] = {}
        warnings: list[str] = []
        block: str | None = None
        for raw in text.splitlines():
            line, _, comment = raw.partition("//")
            line = line.strip()
            indirect = "indirect" in comment
            if not line:
                continue
            if block:
                if line == ")":
                    block = None
                    continue
                self._directive(block, line, indirect, requires, replaces)
                continue
            start = _BLOCK_START_RE.match(line)
            if start:
                block = start.group(1)
                continue
            keyword, _, rest = line.partition(" ")
            if keyword in ("require", "replace"):
                self._directive(keyword, rest.strip(), indirect, requires, replaces)

        deps: list[Dependency] = []
        for module, version, indirect in requires:
            target: tuple[str, str | None] | None = replaces.get(module, (module, version))
            name, resolved = target if target is not None else (module, None)
            if resolved is None:
                warnings.append(f"{module}: reemplazado por una ruta local, no auditable")
                continue
            if not _VERSION_RE.match(resolved):
                warnings.append(f"{name}: versión no auditable ({resolved})")
                continue
            try:
                deps.append(Dependency(Ecosystem.GO, name, resolved, resolved, path, direct=not indirect))
            except DomainError as exc:
                warnings.append(str(exc))
        return Manifest(path, Ecosystem.GO, ManifestKind.LOCKFILE, tuple(deps), tuple(warnings))

    @staticmethod
    def _directive(
        kind: str,
        body: str,
        indirect: bool,
        requires: list[tuple[str, str, bool]],
        replaces: dict[str, tuple[str, str | None] | None],
    ) -> None:
        if kind == "require":
            parts = body.split()
            if len(parts) >= 2:
                requires.append((parts[0], parts[1], indirect))
        elif kind == "replace" and "=>" in body:
            left, right = (side.split() for side in body.split("=>", 1))
            if not left or not right:
                return
            new_module = right[0]
            local = new_module.startswith((".", "/"))
            replaces[left[0]] = None if local else (new_module, right[1] if len(right) > 1 else None)
