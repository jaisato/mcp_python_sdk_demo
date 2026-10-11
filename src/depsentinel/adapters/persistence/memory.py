"""Persistencia en memoria: misma interfaz que la de Postgres, para la CLI (sin servidor) y los tests.

Las escrituras se aplican al instante (no hay rollback); es suficiente porque los casos de uso validan antes de
escribir.
"""

from __future__ import annotations

import builtins
from dataclasses import dataclass, field, replace
from datetime import datetime
from types import TracebackType
from typing import Self

from depsentinel.application.ports import AuditQuery, Delivery, StoredPolicy, UnitOfWorkFactory
from depsentinel.application.security import ApiKey
from depsentinel.domain.model import Audit, AuditSummary
from depsentinel.domain.policy import Policy
from depsentinel.domain.watch import Watch


@dataclass
class MemoryStore:
    audits: dict[str, Audit] = field(default_factory=dict)
    policies: dict[str, StoredPolicy] = field(default_factory=dict)
    watches: dict[str, Watch] = field(default_factory=dict)
    leases: dict[str, datetime] = field(default_factory=dict)
    api_keys: dict[str, ApiKey] = field(default_factory=dict)
    deliveries: list[Delivery] = field(default_factory=list)
    commits: int = 0


class MemoryAuditRepository:
    def __init__(self, store: MemoryStore) -> None:
        self._store = store

    async def add(self, audit: Audit) -> None:
        self._store.audits[audit.id] = audit

    async def get(self, audit_id: str) -> Audit | None:
        return self._store.audits.get(audit_id)

    async def search(self, query: AuditQuery) -> list[AuditSummary]:
        audits = sorted(self._store.audits.values(), key=lambda a: a.created_at, reverse=True)
        result = [
            AuditSummary.of(a)
            for a in audits
            if (query.target is None or a.target.name == query.target)
            and (query.verdict is None or a.verdict is query.verdict)
            and (query.before is None or a.created_at < query.before)
        ]
        return result[: query.limit]


class MemoryPolicyRepository:
    def __init__(self, store: MemoryStore) -> None:
        self._store = store

    async def get(self, name: str) -> StoredPolicy | None:
        return self._store.policies.get(name)

    async def all(self) -> builtins.list[StoredPolicy]:
        return [self._store.policies[k] for k in sorted(self._store.policies)]

    async def save(self, policy: Policy, now: datetime) -> None:
        self._store.policies[policy.name] = StoredPolicy(policy, builtin=False, updated_at=now)

    async def delete(self, name: str) -> bool:
        return self._store.policies.pop(name, None) is not None


class MemoryWatchRepository:
    def __init__(self, store: MemoryStore) -> None:
        self._store = store

    async def add(self, watch: Watch) -> None:
        self._store.watches[watch.id] = watch

    async def get(self, watch_id: str) -> Watch | None:
        return self._store.watches.get(watch_id)

    async def all(self) -> builtins.list[Watch]:
        return sorted(self._store.watches.values(), key=lambda w: w.created_at)

    async def update(self, watch: Watch) -> None:
        if watch.id in self._store.watches:
            self._store.watches[watch.id] = watch
            self._store.leases.pop(watch.id, None)

    async def delete(self, watch_id: str) -> bool:
        self._store.leases.pop(watch_id, None)
        return self._store.watches.pop(watch_id, None) is not None

    async def uses_policy(self, policy_name: str) -> bool:
        return any(w.policy_name == policy_name for w in self._store.watches.values())

    async def claim_due(self, now: datetime, limit: int, lease_until: datetime) -> builtins.list[Watch]:
        due = sorted(
            (
                w
                for w in self._store.watches.values()
                if w.enabled
                and w.next_run_at is not None
                and w.next_run_at <= now
                and (w.id not in self._store.leases or self._store.leases[w.id] < now)
            ),
            key=lambda w: w.next_run_at or now,
        )[:limit]
        for watch in due:
            self._store.leases[watch.id] = lease_until
        return due


class MemoryApiKeyRepository:
    def __init__(self, store: MemoryStore) -> None:
        self._store = store

    async def add(self, key: ApiKey) -> None:
        self._store.api_keys[key.id] = key

    async def get(self, key_id: str) -> ApiKey | None:
        return self._store.api_keys.get(key_id)

    async def get_by_hash(self, key_hash: str) -> ApiKey | None:
        return next((k for k in self._store.api_keys.values() if k.key_hash == key_hash), None)

    async def all(self) -> builtins.list[ApiKey]:
        return list(self._store.api_keys.values())

    async def update(self, key: ApiKey) -> None:
        if key.id in self._store.api_keys:
            self._store.api_keys[key.id] = replace(key)


class MemoryDeliveryRepository:
    def __init__(self, store: MemoryStore) -> None:
        self._store = store

    async def add(self, delivery: Delivery) -> None:
        self._store.deliveries.append(delivery)

    async def list_for_watch(self, watch_id: str, limit: int = 20) -> builtins.list[Delivery]:
        matching = [d for d in self._store.deliveries if d.watch_id == watch_id]
        return sorted(matching, key=lambda d: d.created_at, reverse=True)[:limit]


class MemoryUnitOfWork:
    def __init__(self, store: MemoryStore) -> None:
        self._store = store
        self.audits = MemoryAuditRepository(store)
        self.policies = MemoryPolicyRepository(store)
        self.watches = MemoryWatchRepository(store)
        self.api_keys = MemoryApiKeyRepository(store)
        self.deliveries = MemoryDeliveryRepository(store)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        return None

    async def commit(self) -> None:
        self._store.commits += 1


def memory_uow_factory(store: MemoryStore) -> UnitOfWorkFactory:
    def factory() -> MemoryUnitOfWork:
        return MemoryUnitOfWork(store)

    return factory
