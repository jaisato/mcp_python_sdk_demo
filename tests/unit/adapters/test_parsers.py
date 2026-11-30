from __future__ import annotations

import json
from pathlib import Path

import pytest

from depsentinel.adapters.local_files import LocalDirectoryFiles
from depsentinel.adapters.parsers.catalog import default_registry
from depsentinel.application.errors import InvalidInput, ManifestParseError
from depsentinel.domain.model import Ecosystem, ManifestKind

REGISTRY = default_registry()
ROOT = Path(__file__).resolve().parents[3]


def parse(path: str, text: str | bytes):  # type: ignore[no-untyped-def]
    return REGISTRY.parse(path, text.encode() if isinstance(text, str) else text)


def by_name(manifest) -> dict[str, tuple[str | None, bool, bool]]:  # type: ignore[no-untyped-def]
    return {d.name: (d.version, d.direct, d.dev) for d in manifest.dependencies}


# --------------------------------------------------------------------------- registro


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("requirements.txt", True),
        ("api/requirements-dev.txt", True),
        ("requirements/base.txt", True),
        ("requirements.in", False),
        ("docs/notes.txt", False),
        ("pyproject.toml", True),
        ("sub/uv.lock", True),
        ("poetry.lock", True),
        ("web/package.json", True),
        ("web/node_modules/x/package.json", False),
        ("vendor/github.com/x/go.mod", False),
        ("tests/fixtures/requirements.txt", False),
        ("npm-shrinkwrap.json", True),
        ("go.mod", True),
        ("Cargo.lock", False),
    ],
)
def test_manifest_detection(path: str, expected: bool) -> None:
    assert REGISTRY.is_manifest(path) is expected


def test_registry_errors() -> None:
    with pytest.raises(ManifestParseError, match="no soportado"):
        parse("Gemfile", "")
    with pytest.raises(ManifestParseError, match="UTF-8"):
        parse("requirements.txt", b"\xff\xfe\x00")


@pytest.mark.parametrize(
    ("path", "text"),
    [
        # Sintaxis válida pero otra forma: los parsers daban por hecha la estructura y lanzaban AttributeError o
        # TypeError, que no son ManifestParseError, así que la auditoría entera fallaba en vez de avisar.
        ("pyproject.toml", 'project = "x"'),
        ("pyproject.toml", '[project]\noptional-dependencies = ["a"]'),
        ("pyproject.toml", 'dependency-groups = ["dev"]'),
        ("pyproject.toml", '[tool]\nuv = ["x"]'),
        ("pyproject.toml", '[tool.poetry]\ngroup = ["dev"]'),
        ("uv.lock", '[[package]]\nname = "app"\nsource = { editable = "." }\ndependencies = 5'),
        ("uv.lock", '[[package]]\nname = "app"\nsource = { editable = "." }\ndev-dependencies = ["x"]'),
        ("poetry.lock", '[[package]]\nname = "a"\nversion = "1.0"\nsource = "git"'),
        ("package-lock.json", '{"packages": {"": "x", "node_modules/a": {"version": "1.0.0"}}}'),
        ("package-lock.json", '{"dependencies": ["a"]}'),
        ("package-lock.json", '{"dependencies": {"a": {"version": "1.0.0", "dependencies": ["x"]}}}'),
        # Anidado más allá de la pila: json.loads y tomllib lanzan RecursionError, no su error de sintaxis.
        ("package-lock.json", '{"dependencies": ' + '{"a": {"dependencies": ' * 3000 + "{}" + "}}" * 3000 + "}"),
        ("pyproject.toml", "[project]\ndependencies = " + "[" * 3000 + "]" * 3000),
    ],
)
def test_unexpected_structure_is_a_parse_error(path: str, text: str) -> None:
    with pytest.raises(ManifestParseError, match="estructura no esperada"):
        parse(path, text)


def test_invalid_package_name_in_a_poetry_table_is_a_parse_error() -> None:
    with pytest.raises(ManifestParseError, match="nombre de paquete no válido"):
        parse("pyproject.toml", '[tool.poetry.dependencies]\nrequests = "^2"\n"" = "1.0"')


@pytest.mark.parametrize(
    ("path", "text"),
    [
        # La versión fijada solo se validaba al agregar los paquetes, ya fuera del parser: un lockfile con una
        # versión vacía o con espacios pasaba el parser y hacía fallar la auditoría entera.
        ("uv.lock", '[[package]]\nname = "a"\nversion = ""\nsource = { registry = "https://pypi.org/simple" }'),
        ("poetry.lock", '[[package]]\nname = "a"\nversion = " 1.0 "'),
        ("pyproject.toml", '[tool.poetry.dependencies]\na = "1.0' + "9" * 200 + '"'),
    ],
)
def test_invalid_pinned_version_is_a_parse_error(path: str, text: str) -> None:
    with pytest.raises(ManifestParseError, match="versión de paquete no válido"):
        parse(path, text)


def test_invalid_pinned_version_is_a_warning_where_entries_are_checked_one_by_one() -> None:
    manifest = parse("go.mod", "module x\nrequire a.com/b v1.0.0" + "9" * 200 + "\nrequire c.com/d v1.2.3\n")
    assert [d.name for d in manifest.dependencies] == ["c.com/d"]
    assert any("versión de paquete no válido" in w for w in manifest.warnings)


# --------------------------------------------------------------------------- PyPI


def test_requirements_txt() -> None:
    manifest = parse(
        "requirements.txt",
        "# comentario\n"
        "Django==4.2.1  # fijado\n"
        "requests[socks]==2.31.0 ; python_version >= '3.8'\n"
        "flask>=2.0,<3\n"
        "urllib3===1.26.4\n"
        "numpy==1.*\n"
        "-r base.txt\n"
        "--index-url https://example.invalid/simple\n"
        "git+https://github.com/x/y.git#egg=y\n"
        "pkg @ https://example.invalid/pkg.whl\n"
        "cryptography==42.0.0 \\\n    --hash=sha256:abc\n"
        "!!!invalid!!!\n",
    )
    deps = by_name(manifest)
    assert deps["django"] == ("4.2.1", True, False)
    assert deps["requests"][0] == "2.31.0"
    assert deps["flask"][0] is None and deps["numpy"][0] is None
    assert deps["urllib3"][0] == "1.26.4"
    assert deps["cryptography"][0] == "42.0.0"
    assert "pkg" not in deps and "y" not in deps
    assert manifest.kind is ManifestKind.MANIFEST
    assert len(manifest.warnings) == 3


def test_requirements_dev_and_lock_detection() -> None:
    dev = parse("requirements-dev.txt", "pytest==8.0\n")
    assert dev.kind is ManifestKind.LOCKFILE
    assert by_name(dev)["pytest"] == ("8.0", True, True)
    assert by_name(parse("requirements/test.txt", "x==1\n"))["x"][2] is True
    assert by_name(parse("requirements/base.txt", "x==1\n"))["x"][2] is False
    assert parse("requirements.txt", "\n# vacío\n").kind is ManifestKind.MANIFEST


def test_pyproject_variants() -> None:
    text = """
[project]
dependencies = ["fastapi>=0.100", "pydantic==2.8.0", "bad req !!"]
[project.optional-dependencies]
pdf = ["weasyprint==62.0"]
[dependency-groups]
dev = ["pytest==8.0", {include-group = "lint"}]
[tool.uv]
dev-dependencies = ["ruff==0.5.0"]
[tool.poetry.dependencies]
python = "^3.12"
httpx = "0.27.0"
rich = {version = "^13"}
local = {path = "../local"}
[tool.poetry.dev-dependencies]
black = "==24.1.0"
[tool.poetry.group.docs.dependencies]
mkdocs = "^1.5"
"""
    manifest = parse("pyproject.toml", text)
    deps = by_name(manifest)
    assert manifest.kind is ManifestKind.MANIFEST
    assert deps["pydantic"] == ("2.8.0", True, False)
    assert deps["fastapi"][0] is None
    assert deps["weasyprint"] == ("62.0", True, False)
    assert deps["pytest"][2] is True and deps["ruff"][2] is True
    assert deps["httpx"] == ("0.27.0", True, False)
    assert deps["rich"][0] is None and "local" not in deps and "python" not in deps
    assert deps["black"] == ("24.1.0", True, True)
    assert deps["mkdocs"][2] is True
    assert len(manifest.warnings) == 1
    with pytest.raises(ManifestParseError, match="TOML"):
        parse("pyproject.toml", "[project")


def test_uv_lock_graph() -> None:
    text = """
version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "fastapi" }]
[package.optional-dependencies]
pdf = [{ name = "weasyprint" }]
[package.dev-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "fastapi"
version = "0.110.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "starlette" }]

[[package]]
name = "starlette"
version = "0.36.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "weasyprint"
version = "62.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "pluggy" }]

[[package]]
name = "pluggy"
version = "1.4.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "forked"
version = "1.0.0"
source = { git = "https://github.com/x/forked" }
"""
    manifest = parse("uv.lock", text)
    deps = by_name(manifest)
    assert manifest.kind is ManifestKind.LOCKFILE
    assert deps["fastapi"] == ("0.110.0", True, False)
    assert deps["starlette"] == ("0.36.0", False, False)
    assert deps["weasyprint"] == ("62.0", True, False)
    assert deps["pytest"] == ("8.0.0", True, True)
    assert deps["pluggy"] == ("1.4.0", False, True)
    assert "app" not in deps and "forked" not in deps


def test_real_uv_lock_of_this_repository() -> None:
    manifest = parse("uv.lock", (ROOT / "uv.lock").read_text())
    deps = by_name(manifest)
    assert "depsentinel" not in deps
    assert deps["mcp"][1] is True and deps["mcp"][2] is False
    assert deps["pytest"][2] is True


def test_poetry_lock() -> None:
    text = """
[[package]]
name = "requests"
version = "2.31.0"
category = "main"
[[package]]
name = "pytest"
version = "8.0.0"
groups = ["dev"]
[[package]]
name = "both"
version = "1.0"
groups = ["main", "dev"]
[[package]]
name = "fromgit"
version = "0.1"
[package.source]
type = "git"
"""
    deps = by_name(parse("poetry.lock", text))
    assert deps == {
        "requests": ("2.31.0", False, False),
        "pytest": ("8.0.0", False, True),
        "both": ("1.0", False, False),
    }


# --------------------------------------------------------------------------- npm


def test_package_lock_v3() -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"lodash": "^4"}, "devDependencies": {"jest": "^29"}},
            "node_modules/lodash": {"version": "4.17.15"},
            "node_modules/jest": {"version": "29.7.0", "dev": True},
            "node_modules/jest/node_modules/lodash": {"version": "4.17.15"},
            "node_modules/@scope/pkg": {"version": "1.0.0"},
            "node_modules/linked": {"link": True, "resolved": "packages/linked"},
            "node_modules/gitdep": {"version": "github:x/y#abc"},
            "packages/linked": {"version": "0.0.1"},
        },
    }
    manifest = parse("package-lock.json", json.dumps(lock))
    deps = by_name(manifest)
    assert deps["lodash"] == ("4.17.15", True, False)
    assert deps["jest"] == ("29.7.0", True, True)
    assert deps["@scope/pkg"] == ("1.0.0", False, False)
    assert "linked" not in deps and "gitdep" not in deps
    assert len(manifest.warnings) == 1


def test_package_lock_v1_and_errors() -> None:
    lock = {
        "lockfileVersion": 1,
        "dependencies": {
            "express": {"version": "4.17.1", "dependencies": {"debug": {"version": "2.6.9"}}},
            "mocha": {"version": "10.0.0", "dev": True},
            "broken": "x",
        },
    }
    deps = by_name(parse("npm-shrinkwrap.json", json.dumps(lock)))
    assert deps == {
        "express": ("4.17.1", True, False),
        "debug": ("2.6.9", False, False),
        "mocha": ("10.0.0", True, True),
    }
    with pytest.raises(ManifestParseError, match="JSON"):
        parse("package-lock.json", "{")
    with pytest.raises(ManifestParseError, match="objeto"):
        parse("package-lock.json", "[]")


def test_package_json() -> None:
    manifest = parse(
        "package.json",
        json.dumps(
            {
                "dependencies": {"react": "18.2.0", "lodash": "^4.17.21", "local": "file:../local", "num": 3},
                "optionalDependencies": {"fsevents": "=2.3.3"},
                "devDependencies": {"typescript": "v5.4.5", "tool": "workspace:*"},
            }
        ),
    )
    deps = by_name(manifest)
    assert deps["react"] == ("18.2.0", True, False)
    assert deps["lodash"][0] is None
    assert deps["fsevents"][0] == "2.3.3"
    assert deps["typescript"] == ("5.4.5", True, True)
    assert "local" not in deps and "tool" not in deps and "num" not in deps
    assert manifest.kind is ManifestKind.MANIFEST and len(manifest.warnings) == 3


# --------------------------------------------------------------------------- Go


def test_go_mod() -> None:
    text = """module example.com/app

go 1.22

require github.com/single/dep v1.0.0
require (
\tgithub.com/gin-gonic/gin v1.6.0
\tgolang.org/x/net v0.0.0-20230101000000-abcdefabcdef // indirect
\tgithub.com/old/mod v1.2.0
\tgithub.com/local/mod v1.0.0
\tgithub.com/bad/version master
)

replace github.com/old/mod => github.com/new/mod v1.3.0
replace github.com/local/mod => ../local
replace (
\tgithub.com/x => github.com/y
)
exclude github.com/bad v0.1.0
"""
    manifest = parse("go.mod", text)
    deps = by_name(manifest)
    assert manifest.kind is ManifestKind.LOCKFILE and manifest.ecosystem is Ecosystem.GO
    assert deps["github.com/gin-gonic/gin"] == ("v1.6.0", True, False)
    assert deps["golang.org/x/net"][1] is False
    assert deps["github.com/new/mod"] == ("v1.3.0", True, False)
    assert deps["github.com/single/dep"][0] == "v1.0.0"
    assert "github.com/local/mod" not in deps and "github.com/old/mod" not in deps
    assert len(manifest.warnings) == 2


# --------------------------------------------------------------------------- directorio local


def test_local_directory_listing(tmp_path: Path) -> None:
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "requirements.txt").write_text("a==1\n")
    (tmp_path / ".hidden").mkdir()
    (tmp_path / ".hidden" / "package.json").write_text("{}")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "package.json").write_text("{}")
    (tmp_path / "go.mod").write_text("module x\n")
    (tmp_path / "notes.txt").write_text("x")
    files = LocalDirectoryFiles(REGISTRY)
    listing = files.list_files(str(tmp_path))
    assert [f.path for f in listing.files] == ["go.mod", "api/requirements.txt"]
    assert files.read_file(listing.files[0]) == b"module x\n"
    assert LocalDirectoryFiles(REGISTRY, max_scanned=1).list_files(str(tmp_path)).truncated
    with pytest.raises(InvalidInput):
        files.list_files(str(tmp_path / "go.mod"))
