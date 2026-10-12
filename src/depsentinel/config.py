"""Configuración por variables de entorno (12-factor) validada con pydantic-settings."""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from depsentinel import __version__

_DEV_WEBHOOK_SECRET = "dev-insecure-webhook-secret-change-me"  # noqa: S105 - marcador; prod lo rechaza
# Valores de ejemplo versionados (código y .env.example): nunca válidos en producción.
_INSECURE_SECRETS = frozenset({_DEV_WEBHOOK_SECRET, "dev-webhook-signing-secret-not-for-production"})

CsvList = Annotated[list[str], NoDecode]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore", case_sensitive=False)

    app_env: Literal["dev", "test", "prod"] = "dev"
    app_version: str = __version__
    log_level: str = "INFO"
    log_json: bool = True
    public_base_url: str | None = None

    database_url: str = "postgresql+asyncpg://depsentinel:depsentinel@localhost:5433/depsentinel"
    db_pool_size: int = Field(default=5, ge=1, le=50)

    github_api_url: str = "https://api.github.com"
    github_token: SecretStr | None = None
    osv_api_url: str = "https://api.osv.dev"
    depsdev_api_url: str = "https://api.deps.dev"
    http_timeout_seconds: float = Field(default=20.0, gt=0, le=120)
    http_retries: int = Field(default=3, ge=1, le=6)
    osv_concurrency: int = Field(default=8, ge=1, le=32)
    depsdev_concurrency: int = Field(default=10, ge=1, le=32)
    cache_ttl_seconds: int = Field(default=6 * 3600, ge=0)

    audit_max_files: int = Field(default=60, ge=1, le=500)
    audit_max_file_bytes: int = Field(default=2_000_000, ge=1_000, le=20_000_000)
    audit_max_dependencies: int = Field(default=3_000, ge=1, le=20_000)

    watch_min_interval_minutes: int = Field(default=15, ge=0)
    watch_max: int = Field(default=200, ge=1)
    scheduler_interval_seconds: float = Field(default=30.0, gt=0)
    scheduler_batch_size: int = Field(default=10, ge=1, le=100)
    scheduler_lease_minutes: int = Field(default=15, ge=1)
    scheduler_heartbeat_url: str | None = None

    webhook_signing_secret: SecretStr = SecretStr(_DEV_WEBHOOK_SECRET)
    webhook_allow_private: bool = False

    # Cabeceras Host/Origin aceptadas por el endpoint MCP (protección DNS rebinding del SDK). "*" la desactiva:
    # solo detrás de un proxy que ya controla Host (Caddy en producción).
    mcp_allowed_hosts: CsvList = Field(default_factory=lambda: ["localhost:*", "127.0.0.1:*", "[::1]:*"])
    mcp_allowed_origins: CsvList = Field(
        default_factory=lambda: ["http://localhost:*", "http://127.0.0.1:*", "http://[::1]:*"]
    )
    # Scopes de la identidad local (MCP por stdio y CLI): el proceso lo lanza el propio usuario.
    local_principal_scopes: CsvList = Field(default_factory=lambda: ["admin"])
    metrics_token: SecretStr | None = None

    @field_validator("mcp_allowed_hosts", "mcp_allowed_origins", "local_principal_scopes", mode="before")
    @classmethod
    def _split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("public_base_url")
    @classmethod
    def _strip_slash(cls, value: str | None) -> str | None:
        return value.rstrip("/") if value else None

    @model_validator(mode="after")
    def _production_guards(self) -> Settings:
        if self.app_env != "prod":
            return self
        secret = self.webhook_signing_secret.get_secret_value()
        if secret in _INSECURE_SECRETS or len(secret) < 32:
            raise ValueError("WEBHOOK_SIGNING_SECRET debe tener al menos 32 caracteres en producción")
        if not self.public_base_url or not self.public_base_url.startswith("https://"):
            raise ValueError("PUBLIC_BASE_URL (https://...) es obligatoria en producción")
        if self.webhook_allow_private:
            raise ValueError("WEBHOOK_ALLOW_PRIVATE no puede activarse en producción")
        return self

    @property
    def github_token_value(self) -> str | None:
        return self.github_token.get_secret_value() if self.github_token else None


@lru_cache
def get_settings() -> Settings:
    return Settings()
