"""Selección de manifiestos efectivos: si un directorio tiene lockfile, el lockfile manda."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from depsentinel.domain.model import Ecosystem, Manifest, ManifestKind


@dataclass(frozen=True, slots=True)
class ManifestSelection:
    effective: tuple[Manifest, ...]
    superseded: tuple[str, ...]
    missing_lockfile: tuple[tuple[str, Ecosystem], ...]


def select_effective(manifests: Sequence[Manifest]) -> ManifestSelection:
    """Agrupa por (directorio, ecosistema) y descarta los manifiestos cubiertos por un lockfile.

    ``package.json`` junto a ``package-lock.json`` (o ``pyproject.toml`` junto a ``uv.lock``) declararía rangos que
    el lockfile ya resuelve; auditarlos duplicaría paquetes y avisaría de "dependencias sin fijar" falsas.
    Un grupo sin lockfile se marca como tal para que la política decida si es un problema.
    """
    groups: dict[tuple[str, Ecosystem], list[Manifest]] = {}
    for manifest in manifests:
        groups.setdefault((manifest.directory, manifest.ecosystem), []).append(manifest)

    effective: list[Manifest] = []
    superseded: list[str] = []
    missing: list[tuple[str, Ecosystem]] = []
    for key in sorted(groups, key=lambda k: (k[0], k[1].value)):
        members = sorted(groups[key], key=lambda m: m.path)
        locks = [m for m in members if m.kind is ManifestKind.LOCKFILE]
        if locks:
            effective.extend(locks)
            superseded.extend(m.path for m in members if m.kind is not ManifestKind.LOCKFILE)
        else:
            effective.extend(members)
            missing.append(key)
    return ManifestSelection(tuple(effective), tuple(superseded), tuple(missing))
