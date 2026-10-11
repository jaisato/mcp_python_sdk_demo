"""Repositorios y Unit of Work sobre SQLAlchemy async (Postgres)."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from types import TracebackType
from typing import Any, Self

from sqlalchemy import delete, or_, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from depsentinel.adapters.persistence.models import (
    ApiKeyRow,
    AuditRow,
    CacheRow,
    DeliveryRow,
    PolicyRow,
    WatchRow,
)
from depsentinel.application.codec import audit_from_dict, audit_to_dict
from depsentinel.application.ports import AuditQuery, Delivery, StoredPolicy
from depsentinel.application.security import ApiKey, Scope
from depsentinel.domain.model import (
    Audit,
    AuditStatus,
    AuditSummary,
    AuditTarget,
    RepositorySlug,
    RiskScore,
    SeverityCounts,
    TargetKind,
    Verdict,
)
from depsentinel.domain.policy import Policy
from depsentinel.domain.watch import Channel, ChannelKind, Watch


def create_engine(url: str, *, pool_size: int = 5, echo: bool = False) -> AsyncEngine:
    return create_async_engine(url, pool_size=pool_size, max_overflow=pool_size, pool_pre_ping=True, echo=echo)


def session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


def _uuid(value: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(value)
    except ValueError:
        return None


# --------------------------------------------------------------------------- auditorías


class SqlAuditRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, audit: Audit) -> None:
        counts = audit.vulnerability_counts
        self._session.add(
            AuditRow(
                id=uuid.UUID(audit.id),
                created_at=audit.created_at,
                target_kind=audit.target.kind.value,
                target_name=audit.target.name,
                ref=audit.target.ref,
                commit_sha=audit.target.commit_sha,
                policy_name=audit.policy_name,
                status=audit.status.value,
                verdict=audit.verdict.value,
                risk_score=audit.risk.score,
                risk_grade=audit.risk.grade,
                critical=counts.critical,
                high=counts.high,
                medium=counts.medium,
                low=counts.low,
                unknown=counts.unknown,
                package_count=len(audit.packages),
                document=audit_to_dict(audit),
            )
        )
        await self._session.flush()

    async def get(self, audit_id: str) -> Audit | None:
        key = _uuid(audit_id)
        row = await self._session.get(AuditRow, key) if key else None
        return audit_from_dict(row.document) if row else None

    async def search(self, query: AuditQuery) -> list[AuditSummary]:
        columns = [c for c in AuditRow.__table__.columns if c.name != "document"]
        stmt = select(*columns).order_by(AuditRow.created_at.desc()).limit(query.limit)
        if query.target:
            stmt = stmt.where(AuditRow.target_name == query.target)
        if query.verdict:
            stmt = stmt.where(AuditRow.verdict == query.verdict.value)
        if query.before:
            stmt = stmt.where(AuditRow.created_at < query.before)
        rows = (await self._session.execute(stmt)).mappings().all()
        return [
            AuditSummary(
                id=str(row["id"]),
                target=AuditTarget(TargetKind(row["target_kind"]), row["target_name"], row["ref"], row["commit_sha"]),
                policy_name=row["policy_name"],
                created_at=row["created_at"],
                status=AuditStatus(row["status"]),
                verdict=Verdict(row["verdict"]),
                risk=RiskScore(row["risk_score"], row["risk_grade"]),
                counts=SeverityCounts(row["critical"], row["high"], row["medium"], row["low"], row["unknown"]),
                package_count=row["package_count"],
            )
            for row in rows
        ]


# --------------------------------------------------------------------------- políticas


class SqlPolicyRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    @staticmethod
    def _to_stored(row: PolicyRow) -> StoredPolicy:
        return StoredPolicy(Policy.from_mapping(row.document), builtin=False, updated_at=row.updated_at)

    async def get(self, name: str) -> StoredPolicy | None:
        row = await self._session.get(PolicyRow, name)
        return self._to_stored(row) if row else None

    async def all(self) -> list[StoredPolicy]:
        rows = (await self._session.scalars(select(PolicyRow).order_by(PolicyRow.name))).all()
        return [self._to_stored(r) for r in rows]

    async def save(self, policy: Policy, now: datetime) -> None:
        stmt = insert(PolicyRow).values(name=policy.name, document=policy.to_mapping(), created_at=now, updated_at=now)
        stmt = stmt.on_conflict_do_update(
            index_elements=[PolicyRow.name], set_={"document": stmt.excluded.document, "updated_at": now}
        )
        await self._session.execute(stmt)

    async def delete(self, name: str) -> bool:
        result = await self._session.execute(delete(PolicyRow).where(PolicyRow.name == name))
        return bool(getattr(result, "rowcount", 0))


# --------------------------------------------------------------------------- vigilancias


def _channels_to_json(channels: Sequence[Channel]) -> list[Any]:
    return [{"kind": c.kind.value, "url": c.url} for c in channels]


def _watch_from_row(row: WatchRow) -> Watch:
    return Watch(
        id=str(row.id),
        repository=RepositorySlug.parse(row.repository),
        ref=row.ref,
        policy_name=row.policy_name,
        cron=row.cron,
        timezone=row.timezone,
        channels=tuple(Channel(ChannelKind(c["kind"]), c["url"]) for c in row.channels),
        created_at=row.created_at,
        created_by=row.created_by,
        enabled=row.enabled,
        next_run_at=row.next_run_at,
        last_run_at=row.last_run_at,
        last_audit_id=str(row.last_audit_id) if row.last_audit_id else None,
        last_verdict=Verdict(row.last_verdict) if row.last_verdict else None,
        last_error=row.last_error,
    )


def _apply_watch(row: WatchRow, watch: Watch) -> None:
    row.repository = watch.repository.full_name
    row.ref = watch.ref
    row.policy_name = watch.policy_name
    row.cron = watch.cron
    row.timezone = watch.timezone
    row.channels = _channels_to_json(watch.channels)
    row.enabled = watch.enabled
    row.next_run_at = watch.next_run_at
    row.last_run_at = watch.last_run_at
    row.last_audit_id = uuid.UUID(watch.last_audit_id) if watch.last_audit_id else None
    row.last_verdict = watch.last_verdict.value if watch.last_verdict else None
    row.last_error = watch.last_error


class SqlWatchRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, watch: Watch) -> None:
        row = WatchRow(id=uuid.UUID(watch.id), created_at=watch.created_at, created_by=watch.created_by)
        _apply_watch(row, watch)
        row.locked_until = None
        self._session.add(row)
        await self._session.flush()

    async def get(self, watch_id: str) -> Watch | None:
        key = _uuid(watch_id)
        row = await self._session.get(WatchRow, key) if key else None
        return _watch_from_row(row) if row else None

    async def all(self) -> list[Watch]:
        rows = (await self._session.scalars(select(WatchRow).order_by(WatchRow.created_at))).all()
        return [_watch_from_row(r) for r in rows]

    async def update(self, watch: Watch) -> None:
        row = await self._session.get(WatchRow, uuid.UUID(watch.id))
        if row is None:
            return
        _apply_watch(row, watch)
        # Cualquier actualización tras ejecutar libera el lease del scheduler.
        row.locked_until = None
        await self._session.flush()

    async def delete(self, watch_id: str) -> bool:
        key = _uuid(watch_id)
        if key is None:
            return False
        result = await self._session.execute(delete(WatchRow).where(WatchRow.id == key))
        return bool(getattr(result, "rowcount", 0))

    async def uses_policy(self, policy_name: str) -> bool:
        stmt = select(WatchRow.id).where(WatchRow.policy_name == policy_name).limit(1)
        return (await self._session.scalar(stmt)) is not None

    async def claim_due(self, now: datetime, limit: int, lease_until: datetime) -> list[Watch]:
        stmt = (
            select(WatchRow)
            .where(
                WatchRow.enabled.is_(True),
                WatchRow.next_run_at <= now,
                or_(WatchRow.locked_until.is_(None), WatchRow.locked_until < now),
            )
            .order_by(WatchRow.next_run_at)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        rows = (await self._session.scalars(stmt)).all()
        for row in rows:
            row.locked_until = lease_until
        await self._session.flush()
        return [_watch_from_row(r) for r in rows]


# --------------------------------------------------------------------------- API keys y entregas


def _key_from_row(row: ApiKeyRow) -> ApiKey:
    return ApiKey(
        id=str(row.id),
        name=row.name,
        prefix=row.prefix,
        key_hash=row.key_hash,
        scopes=frozenset(Scope(s) for s in row.scopes),
        created_at=row.created_at,
        created_by=row.created_by,
        expires_at=row.expires_at,
        revoked_at=row.revoked_at,
        last_used_at=row.last_used_at,
    )


class SqlApiKeyRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, key: ApiKey) -> None:
        self._session.add(
            ApiKeyRow(
                id=uuid.UUID(key.id),
                name=key.name,
                prefix=key.prefix,
                key_hash=key.key_hash,
                scopes=sorted(s.value for s in key.scopes),
                created_at=key.created_at,
                created_by=key.created_by,
                expires_at=key.expires_at,
                revoked_at=key.revoked_at,
                last_used_at=key.last_used_at,
            )
        )
        await self._session.flush()

    async def get(self, key_id: str) -> ApiKey | None:
        key = _uuid(key_id)
        row = await self._session.get(ApiKeyRow, key) if key else None
        return _key_from_row(row) if row else None

    async def get_by_hash(self, key_hash: str) -> ApiKey | None:
        row = await self._session.scalar(select(ApiKeyRow).where(ApiKeyRow.key_hash == key_hash))
        return _key_from_row(row) if row else None

    async def all(self) -> list[ApiKey]:
        rows = (await self._session.scalars(select(ApiKeyRow).order_by(ApiKeyRow.created_at))).all()
        return [_key_from_row(r) for r in rows]

    async def update(self, key: ApiKey) -> None:
        row = await self._session.get(ApiKeyRow, uuid.UUID(key.id))
        if row is None:
            return
        row.name = key.name
        row.scopes = sorted(s.value for s in key.scopes)
        row.expires_at = key.expires_at
        row.revoked_at = key.revoked_at
        row.last_used_at = key.last_used_at
        await self._session.flush()


class SqlDeliveryRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, delivery: Delivery) -> None:
        self._session.add(
            DeliveryRow(
                id=uuid.UUID(delivery.id),
                watch_id=uuid.UUID(delivery.watch_id),
                audit_id=uuid.UUID(delivery.audit_id),
                channel=delivery.channel[:300],
                status=delivery.status,
                error=delivery.error,
                created_at=delivery.created_at,
            )
        )
        await self._session.flush()

    async def list_for_watch(self, watch_id: str, limit: int = 20) -> list[Delivery]:
        key = _uuid(watch_id)
        if key is None:
            return []
        stmt = (
            select(DeliveryRow).where(DeliveryRow.watch_id == key).order_by(DeliveryRow.created_at.desc()).limit(limit)
        )
        rows = (await self._session.scalars(stmt)).all()
        return [
            Delivery(
                id=str(r.id),
                watch_id=str(r.watch_id),
                audit_id=str(r.audit_id),
                channel=r.channel,
                status=r.status,
                created_at=r.created_at,
                error=r.error,
            )
            for r in rows
        ]


# --------------------------------------------------------------------------- unit of work


class SqlUnitOfWork:
    """Una sesión (y una transacción) por bloque ``async with``. Sin ``commit()`` explícito, se descarta."""

    audits: SqlAuditRepository
    policies: SqlPolicyRepository
    watches: SqlWatchRepository
    api_keys: SqlApiKeyRepository
    deliveries: SqlDeliveryRepository

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions
        self._session: AsyncSession | None = None

    async def __aenter__(self) -> Self:
        session = self._sessions()
        self._session = session
        self.audits = SqlAuditRepository(session)
        self.policies = SqlPolicyRepository(session)
        self.watches = SqlWatchRepository(session)
        self.api_keys = SqlApiKeyRepository(session)
        self.deliveries = SqlDeliveryRepository(session)
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        if self._session is None:
            return
        try:
            if exc_type is not None:
                await self._session.rollback()
        finally:
            await self._session.close()
            self._session = None

    async def commit(self) -> None:
        if self._session is not None:
            await self._session.commit()


# --------------------------------------------------------------------------- caché y salud


class PostgresCache:
    """Caché compartida entre réplicas (API y scheduler) en la tabla ``upstream_cache``."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def get_many(self, keys: Sequence[str]) -> dict[str, Any]:
        if not keys:
            return {}
        now = datetime.now(UTC)
        async with self._sessions() as session:
            rows = await session.execute(
                select(CacheRow.key, CacheRow.value).where(CacheRow.key.in_(list(keys)), CacheRow.expires_at > now)
            )
            found: dict[str, Any] = {}
            for key, value in rows.all():
                found[key] = value
            return found

    async def set_many(self, items: Mapping[str, Any], ttl_seconds: int) -> None:
        if not items:
            return
        expires = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        values = [{"key": k[:400], "value": v, "expires_at": expires} for k, v in items.items()]
        stmt = insert(CacheRow).values(values)
        stmt = stmt.on_conflict_do_update(
            index_elements=[CacheRow.key], set_={"value": stmt.excluded.value, "expires_at": stmt.excluded.expires_at}
        )
        async with self._sessions() as session:
            await session.execute(stmt)
            await session.commit()

    async def purge_expired(self) -> int:
        async with self._sessions() as session:
            result = await session.execute(delete(CacheRow).where(CacheRow.expires_at <= datetime.now(UTC)))
            await session.commit()
            return int(getattr(result, "rowcount", 0) or 0)


async def ping(engine: AsyncEngine) -> None:
    async with engine.connect() as connection:
        await connection.execute(text("SELECT 1"))
