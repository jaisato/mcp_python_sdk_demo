"""Composition root: el ÚNICO sitio que conoce a la vez los casos de uso y los adaptadores concretos.

- ``server_container``: API REST/MCP y scheduler (Postgres, caché compartida en Postgres, métricas).
- ``local_container``: CLI y MCP por stdio sin base de datos (memoria).
- ``assemble``: lo usan ambos y los tests, que inyectan dobles de todos los puertos.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from datetime import timedelta

from depsentinel.adapters.cache import CachedLicenseSource, CachedVulnerabilitySource, KeyValueCache, MemoryCache
from depsentinel.adapters.depsdev.client import DepsDevLicenseSource
from depsentinel.adapters.github.client import GitHubRepositorySource, github_headers
from depsentinel.adapters.http import Retrier, build_client
from depsentinel.adapters.local_files import LocalDirectoryFiles
from depsentinel.adapters.notify.channels import ChannelNotifier
from depsentinel.adapters.notify.ssrf import UrlGuard
from depsentinel.adapters.osv.client import OsvVulnerabilitySource
from depsentinel.adapters.parsers.catalog import default_registry
from depsentinel.adapters.persistence.memory import MemoryStore, memory_uow_factory
from depsentinel.adapters.persistence.sql import PostgresCache, SqlUnitOfWork, create_engine, ping, session_factory
from depsentinel.adapters.policies.codec import YamlPolicyCodec, load_builtin_policies
from depsentinel.adapters.rendering.renderer import JinjaReportRenderer
from depsentinel.adapters.schedule import CronScheduleCalculator
from depsentinel.adapters.telemetry import PrometheusTelemetry
from depsentinel.application.ports import (
    Clock,
    IdGenerator,
    LicenseSource,
    LocalFiles,
    ManifestParsers,
    Notifier,
    NullTelemetry,
    PolicyCodec,
    ReportRenderer,
    RepositorySource,
    ScheduleCalculator,
    SystemClock,
    Telemetry,
    UnitOfWorkFactory,
    VulnerabilitySource,
    new_id,
)
from depsentinel.application.security import Principal, Scope
from depsentinel.application.use_cases.api_keys import ApiKeyService
from depsentinel.application.use_cases.audit import AuditLimits, AuditService
from depsentinel.application.use_cases.packages import PackageIntelligence, PackageService
from depsentinel.application.use_cases.policies import PolicyService
from depsentinel.application.use_cases.reports import ReportService
from depsentinel.application.use_cases.scheduler import SchedulerService, WatchRunner
from depsentinel.application.use_cases.watches import WatchLimits, WatchService
from depsentinel.config import Settings
from depsentinel.domain.policy import Policy


async def _noop() -> None:
    return None


async def _no_maintenance() -> int:
    return 0


@dataclass
class Infrastructure:
    """Implementaciones de los puertos para un contexto concreto."""

    uow: UnitOfWorkFactory
    repositories: RepositorySource
    vulnerabilities: VulnerabilitySource
    licenses: LicenseSource
    notifier: Notifier
    renderer: ReportRenderer
    schedule: ScheduleCalculator
    parsers: ManifestParsers
    policy_codec: PolicyCodec
    builtin_policies: dict[str, Policy]
    local_files: LocalFiles | None = None
    clock: Clock = field(default_factory=SystemClock)
    ids: IdGenerator = new_id
    telemetry: Telemetry = field(default_factory=NullTelemetry)
    readiness: Callable[[], Awaitable[None]] = _noop
    maintenance: Callable[[], Awaitable[int]] = _no_maintenance


@dataclass
class Container:
    settings: Settings
    audits: AuditService
    packages: PackageService
    reports: ReportService
    policies: PolicyService
    watches: WatchService
    scheduler: SchedulerService
    api_keys: ApiKeyService
    policy_codec: PolicyCodec
    local_principal: Principal
    readiness: Callable[[], Awaitable[None]]
    maintenance: Callable[[], Awaitable[int]]


def local_principal(settings: Settings) -> Principal:
    return Principal(id="local", name="local", scopes=Scope.parse_many(settings.local_principal_scopes))


def assemble(settings: Settings, infra: Infrastructure) -> Container:
    policies = PolicyService(infra.uow, infra.builtin_policies, infra.policy_codec, infra.clock)
    intelligence = PackageIntelligence(infra.vulnerabilities, infra.licenses)
    audits = AuditService(
        uow=infra.uow,
        repositories=infra.repositories,
        parsers=infra.parsers,
        intelligence=intelligence,
        policies=policies,
        clock=infra.clock,
        ids=infra.ids,
        telemetry=infra.telemetry,
        limits=AuditLimits(
            max_files=settings.audit_max_files,
            max_file_bytes=settings.audit_max_file_bytes,
            max_dependencies=settings.audit_max_dependencies,
        ),
        local_files=infra.local_files,
    )
    runner = WatchRunner(
        uow=infra.uow,
        audits=audits,
        notifier=infra.notifier,
        schedule=infra.schedule,
        clock=infra.clock,
        ids=infra.ids,
        telemetry=infra.telemetry,
        public_base_url=settings.public_base_url,
    )
    return Container(
        settings=settings,
        audits=audits,
        packages=PackageService(intelligence, policies, infra.clock),
        reports=ReportService(audits, infra.renderer),
        policies=policies,
        watches=WatchService(
            uow=infra.uow,
            policies=policies,
            schedule=infra.schedule,
            notifier=infra.notifier,
            runner=runner,
            clock=infra.clock,
            ids=infra.ids,
            limits=WatchLimits(max_watches=settings.watch_max),
        ),
        scheduler=SchedulerService(
            uow=infra.uow,
            runner=runner,
            clock=infra.clock,
            batch_size=settings.scheduler_batch_size,
            lease=timedelta(minutes=settings.scheduler_lease_minutes),
        ),
        api_keys=ApiKeyService(infra.uow, infra.clock, infra.ids),
        policy_codec=infra.policy_codec,
        local_principal=local_principal(settings),
        readiness=infra.readiness,
        maintenance=infra.maintenance,
    )


async def _external_sources(
    settings: Settings, stack: AsyncExitStack, cache: KeyValueCache
) -> tuple[RepositorySource, VulnerabilitySource, LicenseSource, Notifier]:
    retrier = Retrier(attempts=settings.http_retries)
    timeout = settings.http_timeout_seconds
    github = build_client(
        base_url=settings.github_api_url, timeout=timeout, headers=github_headers(settings.github_token_value)
    )
    osv = build_client(base_url=settings.osv_api_url, timeout=timeout, max_connections=settings.osv_concurrency * 2)
    depsdev = build_client(
        base_url=settings.depsdev_api_url, timeout=timeout, max_connections=settings.depsdev_concurrency * 2
    )
    webhooks = build_client(timeout=10.0)
    for client in (github, osv, depsdev, webhooks):
        stack.push_async_callback(client.aclose)
    vulnerabilities = OsvVulnerabilitySource(osv, retrier, concurrency=settings.osv_concurrency)
    licenses = DepsDevLicenseSource(depsdev, retrier, concurrency=settings.depsdev_concurrency)
    notifier = ChannelNotifier(
        webhooks,
        Retrier(attempts=2),
        UrlGuard(allow_private=settings.webhook_allow_private),
        signing_secret=settings.webhook_signing_secret.get_secret_value(),
    )
    return (
        GitHubRepositorySource(github, retrier),
        CachedVulnerabilitySource(vulnerabilities, cache, settings.cache_ttl_seconds),
        CachedLicenseSource(licenses, cache, settings.cache_ttl_seconds),
        notifier,
    )


@dataclass(frozen=True)
class _Shared:
    renderer: JinjaReportRenderer
    schedule: CronScheduleCalculator
    parsers: ManifestParsers
    policy_codec: YamlPolicyCodec
    builtin_policies: dict[str, Policy]


def _shared(settings: Settings) -> _Shared:
    codec = YamlPolicyCodec()
    return _Shared(
        renderer=JinjaReportRenderer(product_version=settings.app_version),
        schedule=CronScheduleCalculator(min_interval=timedelta(minutes=settings.watch_min_interval_minutes)),
        parsers=default_registry(),
        policy_codec=codec,
        builtin_policies=load_builtin_policies(codec),
    )


@asynccontextmanager
async def server_container(settings: Settings) -> AsyncIterator[Container]:
    engine = create_engine(settings.database_url, pool_size=settings.db_pool_size)
    sessions = session_factory(engine)
    cache = PostgresCache(sessions)
    shared = _shared(settings)
    try:
        async with AsyncExitStack() as stack:
            repositories, vulnerabilities, licenses, notifier = await _external_sources(settings, stack, cache)

            async def readiness() -> None:
                await ping(engine)

            infra = Infrastructure(
                uow=lambda: SqlUnitOfWork(sessions),
                repositories=repositories,
                vulnerabilities=vulnerabilities,
                licenses=licenses,
                notifier=notifier,
                renderer=shared.renderer,
                schedule=shared.schedule,
                parsers=shared.parsers,
                policy_codec=shared.policy_codec,
                builtin_policies=shared.builtin_policies,
                telemetry=PrometheusTelemetry(),
                readiness=readiness,
                maintenance=cache.purge_expired,
            )
            yield assemble(settings, infra)
    finally:
        await engine.dispose()


@asynccontextmanager
async def local_container(settings: Settings, store: MemoryStore | None = None) -> AsyncIterator[Container]:
    shared = _shared(settings)
    async with AsyncExitStack() as stack:
        repositories, vulnerabilities, licenses, notifier = await _external_sources(settings, stack, MemoryCache())
        infra = Infrastructure(
            uow=memory_uow_factory(store or MemoryStore()),
            repositories=repositories,
            vulnerabilities=vulnerabilities,
            licenses=licenses,
            notifier=notifier,
            renderer=shared.renderer,
            schedule=shared.schedule,
            parsers=shared.parsers,
            policy_codec=shared.policy_codec,
            builtin_policies=shared.builtin_policies,
            local_files=LocalDirectoryFiles(shared.parsers),
        )
        yield assemble(settings, infra)
