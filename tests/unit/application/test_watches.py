from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

import pytest

from depsentinel.application.errors import InvalidInput, LimitExceeded, NotFound, PermissionDenied
from depsentinel.application.use_cases.watches import WatchLimits
from depsentinel.domain.model import Verdict
from depsentinel.domain.severity import Severity
from tests.factories import ADMIN, READER, Harness, vuln

HOOK = ("webhook", "https://hooks.example.com/depsentinel")


@pytest.fixture
def watched(harness: Harness) -> Harness:
    harness.repos.add("acme/webapp", "main", {"requirements.txt": "jinja2==2.10\n"})
    harness.vulns.add("pypi:jinja2@2.10", vuln(severity=Severity.HIGH))
    return harness


async def test_create_and_manage_watch(watched: Harness) -> None:
    watches = watched.container.watches
    watch = await watches.create(
        ADMIN, "acme/webapp", ref="main", cron="0 6 * * 1", timezone="Europe/Madrid", channels=[HOOK]
    )
    assert watch.next_run_at == watched.clock.now()
    assert watch.created_by == "admin"
    assert [w.id for w in await watches.list_watches(READER)] == [watch.id]
    assert (await watches.get(READER, watch.id)).cron == "0 6 * * 1"

    paused = await watches.set_enabled(ADMIN, watch.id, False)
    assert not paused.enabled and paused.next_run_at == watch.next_run_at
    resumed = await watches.set_enabled(ADMIN, watch.id, True)
    assert resumed.enabled and resumed.next_run_at is not None and resumed.next_run_at > watched.clock.now()

    await watches.delete(ADMIN, watch.id)
    with pytest.raises(NotFound):
        await watches.get(READER, watch.id)
    with pytest.raises(NotFound):
        await watches.delete(ADMIN, watch.id)
    with pytest.raises(NotFound):
        await watches.set_enabled(ADMIN, watch.id, True)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"cron": "every day"}, "cron"),
        ({"timezone": "Mars/Olympus"}, "zona horaria"),
        ({"channels": [("pigeon", "https://x.example")]}, "pigeon"),
        ({"channels": [("slack", "https://example.com/x")]}, "Slack"),
        ({"channels": [HOOK] * 6}, "máximo"),
    ],
)
async def test_invalid_watches(watched: Harness, kwargs: dict[str, object], message: str) -> None:
    with pytest.raises(InvalidInput, match=message):
        await watched.container.watches.create(ADMIN, "acme/webapp", **kwargs)  # type: ignore[arg-type]


async def test_watch_guards(watched: Harness) -> None:
    watches = watched.container.watches
    with pytest.raises(PermissionDenied):
        await watches.create(READER, "acme/webapp")
    with pytest.raises(NotFound):
        await watches.create(ADMIN, "acme/webapp", policy="ghost")
    watched.notifier.rejected_urls.add(HOOK[1])
    with pytest.raises(InvalidInput, match="rechazado"):
        await watches.create(ADMIN, "acme/webapp", channels=[HOOK])
    object.__setattr__(watches, "_limits", WatchLimits(max_watches=1))
    await watches.create(ADMIN, "acme/webapp")
    with pytest.raises(LimitExceeded):
        await watches.create(ADMIN, "acme/webapp")


async def test_scheduler_alerts_only_when_worse(watched: Harness) -> None:
    container = watched.container
    watch = await container.watches.create(ADMIN, "acme/webapp", cron="0 * * * *", channels=[HOOK])

    [first] = await container.scheduler.tick()
    assert first.alerted and first.audit is not None and first.audit.verdict is Verdict.FAIL
    assert first.watch.last_verdict is Verdict.FAIL and first.watch.next_run_at is not None
    assert len(watched.notifier.sent) == 1
    channel, alert = watched.notifier.sent[0]
    assert alert.previous_verdict is None and alert.report_url and alert.report_url.endswith("/report.html")
    assert channel.url == HOOK[1]

    assert await container.scheduler.tick() == []  # aún no vence

    watched.clock.advance(hours=1, minutes=1)
    [second] = await container.scheduler.tick()
    assert not second.alerted and second.diff is not None and not second.diff.worsened
    assert len(watched.notifier.sent) == 1

    watched.vulns.add("pypi:jinja2@2.10", vuln("GHSA-new0-new0-new0", Severity.CRITICAL))
    watched.clock.advance(hours=1)
    [third] = await container.scheduler.tick()
    assert third.alerted
    assert [f.vulnerability_id for f in watched.notifier.sent[-1][1].new_findings] == ["GHSA-new0-new0-new0"]

    deliveries = await container.watches.deliveries(READER, watch.id)
    assert [d.status for d in deliveries] == ["sent", "sent"]


async def test_failed_delivery_and_failed_audit(watched: Harness) -> None:
    container = watched.container
    watched.notifier.fail_urls.add(HOOK[1])
    watch = await container.watches.create(ADMIN, "acme/webapp", channels=[HOOK])
    run = await container.watches.run_now(ADMIN, watch.id)
    assert not run.alerted
    assert [d.status for d in run.deliveries] == ["failed"]

    watched.repos.fail_with = NotFound("repositorio borrado")
    broken = await container.watches.run_now(ADMIN, watch.id)
    assert broken.error == "repositorio borrado"
    assert broken.watch.last_error == "repositorio borrado"
    assert (await container.watches.get(READER, watch.id)).last_error == "repositorio borrado"


async def test_lease_prevents_double_claim(watched: Harness) -> None:
    await watched.container.watches.create(ADMIN, "acme/webapp")
    async with watched.container.watches._uow() as uow:  # simula otra réplica que ya la reservó
        now = watched.clock.now()
        claimed = await uow.watches.claim_due(now, 10, now + timedelta(minutes=15))
    assert len(claimed) == 1
    assert await watched.container.scheduler.tick() == []
    watched.clock.advance(minutes=16)
    assert len(await watched.container.scheduler.tick()) == 1


async def test_scheduler_survives_unexpected_errors(watched: Harness, caplog: pytest.LogCaptureFixture) -> None:
    await watched.container.watches.create(ADMIN, "acme/webapp")
    runner = watched.container.scheduler._runner

    async def explode(watch: object) -> object:
        raise RuntimeError("boom")

    object.__setattr__(runner, "run", explode)
    with caplog.at_level(logging.ERROR):
        assert await watched.container.scheduler.tick() == []
    assert "error inesperado" in caplog.text


async def test_pausing_or_deleting_during_a_run_is_respected(watched: Harness) -> None:
    """La ejecución guarda su resultado sobre la vigilancia actual, no sobre la copia reservada al empezar."""
    container = watched.container
    watch = await container.watches.create(ADMIN, "acme/webapp", channels=[HOOK])
    resolve_ref = watched.repos.resolve_ref

    async def pause_while_auditing(*args: Any) -> Any:
        await container.watches.set_enabled(ADMIN, watch.id, False)
        return await resolve_ref(*args)

    object.__setattr__(watched.repos, "resolve_ref", pause_while_auditing)
    [run] = await container.scheduler.tick()
    current = await container.watches.get(READER, watch.id)
    assert not current.enabled and not run.watch.enabled
    assert run.audit is not None and current.last_audit_id == run.audit.id
    assert [d.status for d in await container.watches.deliveries(READER, watch.id)] == ["sent"]

    async def delete_while_auditing(*args: Any) -> Any:
        await container.watches.delete(ADMIN, watch.id)
        return await resolve_ref(*args)

    object.__setattr__(watched.repos, "resolve_ref", delete_while_auditing)
    watched.vulns.add("pypi:jinja2@2.10", vuln("GHSA-new0-new0-new0", Severity.CRITICAL))
    deleted = await container.watches.run_now(ADMIN, watch.id)
    assert deleted.audit is not None and deleted.alerted
    # Ni se resucita la vigilancia ni quedan entregas huérfanas (en Postgres, violación de clave ajena).
    assert watched.store.watches == {}
    assert [d.audit_id for d in watched.store.deliveries] == [current.last_audit_id]

    object.__setattr__(watched.repos, "resolve_ref", resolve_ref)
    again = await container.watches.create(ADMIN, "acme/webapp")
    watched.repos.fail_with = NotFound("repositorio borrado")

    async def delete_then_fail(*args: Any) -> Any:
        await container.watches.delete(ADMIN, again.id)
        return await resolve_ref(*args)

    object.__setattr__(watched.repos, "resolve_ref", delete_then_fail)
    failed = await container.watches.run_now(ADMIN, again.id)
    assert failed.error == "repositorio borrado" and watched.store.watches == {}
