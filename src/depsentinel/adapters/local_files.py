"""Lectura de manifiestos de un directorio local (CLI en CI): mismo flujo que GitHub pero sin red."""

from __future__ import annotations

import os
from pathlib import Path

from depsentinel.adapters.parsers.registry import EXCLUDED_DIRS
from depsentinel.application.errors import InvalidInput
from depsentinel.application.ports import FileListing, ManifestParsers, SourceFile

_MAX_SCANNED = 50_000


class LocalDirectoryFiles:
    def __init__(self, parsers: ManifestParsers, *, max_scanned: int = _MAX_SCANNED) -> None:
        self._parsers = parsers
        self._max_scanned = max_scanned

    def list_files(self, root: str) -> FileListing:
        base = Path(root).expanduser()
        if not base.is_dir():
            raise InvalidInput(f"no es un directorio: {root}")
        base = base.resolve()
        files: list[SourceFile] = []
        scanned = 0
        truncated = False
        for current, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS and not d.startswith("."))
            for filename in sorted(filenames):
                scanned += 1
                if scanned > self._max_scanned:
                    truncated = True
                    break
                full = Path(current) / filename
                relative = full.relative_to(base).as_posix()
                if self._parsers.is_manifest(relative) and full.is_file() and not full.is_symlink():
                    files.append(SourceFile(path=relative, size=full.stat().st_size, handle=str(full)))
            if truncated:
                break
        return FileListing(files=tuple(files), truncated=truncated)

    def read_file(self, file: SourceFile) -> bytes:
        return Path(file.handle).read_bytes()
