"""Integración con Postgres real: migraciones, repositorios, ``SKIP LOCKED`` y caché.

Requiere ``TEST_DATABASE_URL`` (``make test-integration`` levanta Postgres del compose). Cada ejecución usa una
base de datos propia (``<db>_it``) que se crea y se migra desde cero.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from depsentinel.adapters.persistence.sql import (
    PostgresCache,
    SqlUnitOfWork,
    create_engine,
    ping,
    session_factory,
)
from depsentinel.application.ports import AuditQuery, Delivery
from depsentinel.application.security import ApiKey, Scope
from depsentinel.bootstrap import Container, Infrastructure, assemble
from depsentinel.domain.model import RepositorySlug, Verdict
from depsentinel.domain.policy import Policy
from depsentinel.domain.watch import Channel, ChannelKind, Watch
from tests.factories import ADMIN, WEBAPP_MAIN, Harness, assessment, audit, build_harness, finding, pkg, vuln
from tests.stubs.fakes import T0

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]


def _urls() -> tuple[str, str]:
    base = os.environ.get("TEST_DATABASE_URL")
    if not base:
        pytest.skip("TEST_DATABASE_URL no definida")
    url = make_url(base)
    test_url = url.set(database=f"{url.database}_it")
    return url.render_as_string(hide_password=False), test_url.render_as_string(hide_password=False)


def _alembic(url: str) -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.attributes["database_url"] = url
    config.attributes["configure_logger"] = False
    return config


async def _recreate_database(admin_url: str, database: str) -> None:
    engine = create_async_engine(admin_url, isolation_level="AUTOCOMMIT")
    async with engine.connect() as conn:
        await conn.execute(text(f'DROP DATABASE IF EXISTS "{database}" WITH (FORCE)'))
        await conn.execute(text(f'CREATE DATABASE "{database}"'))
    await engine.dispose()


@pytest.fixture(scope="module")
def database_url() -> str:
    admin_url, test_url = _urls()
    asyncio.run(_recreate_database(admin_url, make_url(test_url).database or ""))
    config = _alembic(test_url)
    # Migraciones completas arriba, abajo y otra vez arriba: el downgrade también se prueba.
    command.upgrade(config, "head")
    command.downgrade(config, "base")
    command.upgrade(config, "head")
    return test_url


@pytest.fixture
async def engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    engine = create_engine(database_url)
    async with engine.begin() as conn:
        await conn.execute(
            text("TRUNCATE audits, policies, deliveries, watches, api_keys, upstream_cache RESTART IDENTITY CASCADE")
        )
    yield engine
    await engine.dispose()


def uow(engine: AsyncEngine) -> SqlUnitOfWork:
    return SqlUnitOfWork(session_factory(engine))


async def test_database_is_reachable(engine: AsyncEngine) -> None:
    await ping(engine)


async def test_audit_repository_roundtrip_and_search(engine: AsyncEngine) -> None:
    first = audit(
        "10000000-0000-4000-8000-000000000001",
        findings=(finding(),),
        packages=(assessment(pkg("jinja2", "2.10"), vuln()),),
        verdict=Verdict.FAIL,
    )
    second = replace(audit("10000000-0000-4000-8000-000000000002"), created_at=T0 + timedelta(minutes=1))
    async with uow(engine) as unit:
        await unit.audits.add(first)
        await unit.audits.add(second)
        await unit.commit()
    async with uow(engine) as unit:
        assert await unit.audits.get(first.id) == first
        assert await unit.audits.get("not-a-uuid") is None
        assert await unit.audits.get("10000000-0000-4000-8000-00000000ffff") is None
        listed = await unit.audits.search(AuditQuery(target="acme/webapp"))
        assert [s.id for s in listed] == [second.id, first.id]
        assert listed[1].counts.high == 1 and listed[1].package_count == 1
        assert [s.id for s in await unit.audits.search(AuditQuery(verdict=Verdict.FAIL))] == [first.id]
        assert [s.id for s in await unit.audits.search(AuditQuery(before=second.created_at))] == [first.id]


async def _add_then_fail(engine: AsyncEngine) -> None:
    async with uow(engine) as unit:
        await unit.audits.add(audit("20000000-0000-4000-8000-000000000001"))
        raise RuntimeError("fallo a mitad")


async def test_uncommitted_work_is_rolled_back(engine: AsyncEngine) -> None:
    with pytest.raises(RuntimeError, match="fallo a mitad"):
        await _add_then_fail(engine)
    async with uow(engine) as unit:
        assert await unit.audits.get("20000000-0000-4000-8000-000000000001") is None


async def test_policies_keys_and_deliveries(engine: AsyncEngine) -> None:
    policy = Policy.from_mapping({"name": "acme", "description": "x"})
    key = ApiKey(
        "30000000-0000-4000-8000-000000000001", "ci", "dsk_abc", "h" * 64, frozenset({Scope.ADMIN}), T0, "admin"
    )
    async with uow(engine) as unit:
        await unit.policies.save(policy, T0)
        await unit.policies.save(replace(policy, description="y"), T0 + timedelta(hours=1))
        await unit.api_keys.add(key)
        await unit.commit()
    async with uow(engine) as unit:
        stored = await unit.policies.get("acme")
        assert stored is not None and stored.policy.description == "y"
        assert [p.policy.name for p in await unit.policies.all()] == ["acme"]
        assert await unit.api_keys.get_by_hash("h" * 64) == key
        assert await unit.api_keys.get("bad") is None
        await unit.api_keys.update(replace(key, revoked_at=T0))
        await unit.api_keys.update(replace(key, id="30000000-0000-4000-8000-00000000ffff"))
        await unit.commit()
    async with uow(engine) as unit:
        assert [k.revoked_at for k in await unit.api_keys.all()] == [T0]
        assert await unit.policies.delete("acme") and not await unit.policies.delete("acme")
        await unit.commit()


def _watch(watch_id: str) -> Watch:
    return Watch(
        id=watch_id,
        repository=RepositorySlug("acme", "webapp"),
        ref="main",
        policy_name="default",
        cron="0 6 * * *",
        timezone="UTC",
        channels=(Channel(ChannelKind.WEBHOOK, "https://h.example/x"),),
        created_at=T0,
        created_by="admin",
        next_run_at=T0,
    )


async def test_claim_due_skips_locked_rows_across_sessions(engine: AsyncEngine) -> None:
    ids = [f"40000000-0000-4000-8000-00000000000{i}" for i in range(4)]
    async with uow(engine) as unit:
        for watch_id in ids:
            await unit.watches.add(_watch(watch_id))
        await unit.commit()

    lease = T0 + timedelta(minutes=15)
    # Dos "schedulers" concurrentes: el segundo no ve las filas bloqueadas por el primero (SKIP LOCKED).
    async with uow(engine) as first, uow(engine) as second:
        claimed_first = await first.watches.claim_due(T0, 2, lease)
        claimed_second = await second.watches.claim_due(T0, 10, lease)
        await first.commit()
        await second.commit()
    first_ids = {w.id for w in claimed_first}
    second_ids = {w.id for w in claimed_second}
    assert len(first_ids) == 2 and len(second_ids) == 2 and not first_ids & second_ids

    async with uow(engine) as unit:
        assert await unit.watches.claim_due(T0, 10, lease) == []  # todas tienen lease vigente
        watch = await unit.watches.get(ids[0])
        assert watch is not None
        await unit.watches.update(replace(watch, last_verdict=Verdict.WARN, last_audit_id=ids[0], next_run_at=T0))
        await unit.deliveries.add(Delivery(ids[3], ids[0], ids[0], "webhook:https://h.example/…", "sent", T0))
        await unit.commit()
    async with uow(engine) as unit:
        [released] = await unit.watches.claim_due(T0, 10, lease)
        assert released.id == ids[0] and released.last_verdict is Verdict.WARN
        assert [d.status for d in await unit.deliveries.list_for_watch(ids[0])] == ["sent"]
        # Sin próxima ejecución (su cron no se puede planificar) no se reclama, aunque ya no tenga lease.
        await unit.watches.update(replace(released, next_run_at=None))
        assert await unit.watches.claim_due(T0, 10, lease) == []
        assert await unit.deliveries.list_for_watch("bad") == []
        assert await unit.watches.uses_policy("default") and not await unit.watches.uses_policy("ghost")
        assert len(await unit.watches.all()) == 4
        assert await unit.watches.get("bad") is None
        await unit.watches.update(_watch("40000000-0000-4000-8000-00000000ffff"))
        assert await unit.watches.delete(ids[0]) and not await unit.watches.delete(ids[0])
        assert not await unit.watches.delete("bad")
        await unit.commit()


async def test_postgres_cache(engine: AsyncEngine) -> None:
    cache = PostgresCache(session_factory(engine))
    assert await cache.get_many([]) == {}
    await cache.set_many({}, 60)
    await cache.set_many({"a": {"x": 1}, "b": [1, 2]}, 60)
    await cache.set_many({"a": {"x": 2}}, 60)
    await cache.set_many({"old": True}, -1)
    assert await cache.get_many(["a", "b", "old", "zz"]) == {"a": {"x": 2}, "b": [1, 2]}
    assert await cache.purge_expired() == 1


def _postgres_container(engine: AsyncEngine) -> tuple[Harness, Container]:
    """Casos de uso reales sobre Postgres, con los dobles del harness en las fuentes externas."""
    harness = build_harness()
    sessions = session_factory(engine)
    container = harness.container
    infra = Infrastructure(
        uow=lambda: SqlUnitOfWork(sessions),
        repositories=harness.repos,
        vulnerabilities=harness.vulns,
        licenses=harness.licenses,
        notifier=harness.notifier,
        renderer=container.reports._renderer,
        schedule=container.watches._schedule,
        parsers=container.audits._parsers,
        policy_codec=container.policy_codec,
        builtin_policies=container.policies._builtin,
        clock=harness.clock,
        ids=lambda: str(uuid.uuid4()),
    )
    return harness, assemble(container.settings, infra)


async def test_full_flow_on_postgres(engine: AsyncEngine) -> None:
    """Los casos de uso reales sobre Postgres: auditoría, vigilancia, alerta y API keys."""
    harness, real = _postgres_container(engine)
    harness.repos.add("acme/webapp", "main", WEBAPP_MAIN)
    harness.vulns.add("pypi:jinja2@2.10", vuln())

    result = await real.audits.audit_repository(ADMIN, "acme/webapp")
    assert (await real.audits.get(ADMIN, result.id)).verdict is Verdict.FAIL
    watch = await real.watches.create(ADMIN, "acme/webapp", channels=[("webhook", "https://h.example/x")])
    [run] = await real.scheduler.tick()
    assert run.alerted and run.watch.id == watch.id
    _, token = await real.api_keys.create(ADMIN, "ci", ["audits:read"])
    principal = await real.api_keys.authenticate(token)
    assert principal is not None and principal.scopes == frozenset({Scope.AUDITS_READ})


async def test_watch_run_keeps_concurrent_pause_and_survives_delete(engine: AsyncEngine) -> None:
    """Pausar o borrar una vigilancia mientras se audita: ni se reactiva ni falla la clave ajena de deliveries."""
    harness, real = _postgres_container(engine)
    harness.repos.add("acme/race", "main", WEBAPP_MAIN)
    harness.vulns.add("pypi:jinja2@2.10", vuln())
    watch = await real.watches.create(ADMIN, "acme/race", channels=[("webhook", "https://h.example/x")])
    resolve_ref = harness.repos.resolve_ref

    async def pause_while_auditing(*args: Any) -> Any:
        await real.watches.set_enabled(ADMIN, watch.id, False)
        return await resolve_ref(*args)

    object.__setattr__(harness.repos, "resolve_ref", pause_while_auditing)
    run = await real.watches.run_now(ADMIN, watch.id)
    stored = await real.watches.get(ADMIN, watch.id)
    assert run.alerted and run.audit is not None
    assert not stored.enabled and stored.last_audit_id == run.audit.id
    assert len(await real.watches.deliveries(ADMIN, watch.id)) == 1

    async def delete_while_auditing(*args: Any) -> Any:
        await real.watches.delete(ADMIN, watch.id)
        return await resolve_ref(*args)

    object.__setattr__(harness.repos, "resolve_ref", delete_while_auditing)
    harness.vulns.add("pypi:jinja2@2.10", vuln("GHSA-new0-new0-new0"))
    deleted = await real.watches.run_now(ADMIN, watch.id)
    assert deleted.audit is not None and deleted.alerted
    assert all(w.id != watch.id for w in await real.watches.list_watches(ADMIN))
