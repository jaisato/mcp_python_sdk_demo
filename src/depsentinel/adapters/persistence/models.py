"""Esquema relacional. El agregado ``Audit`` se guarda como documento JSONB (inmutable, se lee entero) con las
columnas por las que se filtra y ordena extraídas e indexadas (ver ADR 0006)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, MetaData, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map = {  # noqa: RUF012 - API declarativa de SQLAlchemy
        datetime: DateTime(timezone=True),
        dict[str, Any]: JSONB,
        list[Any]: JSONB,
    }


class AuditRow(Base):
    __tablename__ = "audits"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    created_at: Mapped[datetime]
    target_kind: Mapped[str] = mapped_column(String(20))
    target_name: Mapped[str] = mapped_column(String(300))
    ref: Mapped[str | None] = mapped_column(String(255))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    policy_name: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20))
    verdict: Mapped[str] = mapped_column(String(10))
    risk_score: Mapped[int] = mapped_column(Integer)
    risk_grade: Mapped[str] = mapped_column(String(2))
    critical: Mapped[int] = mapped_column(Integer)
    high: Mapped[int] = mapped_column(Integer)
    medium: Mapped[int] = mapped_column(Integer)
    low: Mapped[int] = mapped_column(Integer)
    unknown: Mapped[int] = mapped_column(Integer)
    package_count: Mapped[int] = mapped_column(Integer)
    document: Mapped[dict[str, Any]]

    __table_args__ = (
        Index("ix_audits_created_at", "created_at"),
        Index("ix_audits_target_created", "target_name", "created_at"),
        Index("ix_audits_verdict_created", "verdict", "created_at"),
    )


class PolicyRow(Base):
    __tablename__ = "policies"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    document: Mapped[dict[str, Any]]
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]


class WatchRow(Base):
    __tablename__ = "watches"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    repository: Mapped[str] = mapped_column(String(140))
    ref: Mapped[str | None] = mapped_column(String(255))
    policy_name: Mapped[str] = mapped_column(String(64))
    cron: Mapped[str] = mapped_column(String(120))
    timezone: Mapped[str] = mapped_column(String(64))
    channels: Mapped[list[Any]]
    enabled: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime]
    created_by: Mapped[str] = mapped_column(String(100))
    next_run_at: Mapped[datetime | None]
    last_run_at: Mapped[datetime | None]
    last_audit_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    last_verdict: Mapped[str | None] = mapped_column(String(10))
    last_error: Mapped[str | None] = mapped_column(Text)
    # Lease del scheduler: mientras no caduque, ninguna otra réplica reclama la vigilancia.
    locked_until: Mapped[datetime | None]

    __table_args__ = (
        Index("ix_watches_due", "enabled", "next_run_at"),
        Index("ix_watches_policy_name", "policy_name"),
    )


class ApiKeyRow(Base):
    __tablename__ = "api_keys"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    prefix: Mapped[str] = mapped_column(String(16))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scopes: Mapped[list[Any]]
    created_at: Mapped[datetime]
    created_by: Mapped[str] = mapped_column(String(100))
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    last_used_at: Mapped[datetime | None]


class DeliveryRow(Base):
    __tablename__ = "deliveries"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    watch_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("watches.id", ondelete="CASCADE"))
    audit_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    channel: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(10))
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime]

    __table_args__ = (Index("ix_deliveries_watch_created", "watch_id", "created_at"),)


class CacheRow(Base):
    __tablename__ = "upstream_cache"

    key: Mapped[str] = mapped_column(String(400), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONB)
    expires_at: Mapped[datetime]

    __table_args__ = (Index("ix_upstream_cache_expires_at", "expires_at"),)
