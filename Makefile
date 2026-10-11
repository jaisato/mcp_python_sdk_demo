# DepSentinel: tareas de desarrollo (WSL2 Ubuntu + Docker Engine).
SHELL := /bin/bash
export LOCAL_UID := $(shell id -u)
export LOCAL_GID := $(shell id -g)

COMPOSE := docker compose
RUN := $(COMPOSE) run --rm --no-deps api
PYTEST_UNIT := pytest -m "not integration and not e2e and not live"
PROD := docker compose -p depsentinel-prod -f deploy/compose.prod.yaml -f deploy/compose.local.yaml --env-file deploy/.env

.DEFAULT_GOAL := help
.PHONY: help bootstrap build up down clean restart logs ps shell migrate seed fmt lint typecheck arch test \
        test-unit cov test-integration test-e2e check mcp-stdio mcp-inspector openapi image prod-local \
        prod-local-down audit-self lf

help: ## Muestra esta ayuda
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

bootstrap: ## Primera puesta en marcha: .env, imagen, Postgres, migraciones y API key de admin
	@test -f .env || (printf '# Secretos locales (no versionado). Ver .env.example\nGITHUB_TOKEN=\n' > .env && echo "Creado .env")
	$(COMPOSE) build
	$(COMPOSE) up -d --wait postgres
	$(COMPOSE) run --rm migrate
	@$(MAKE) --no-print-directory seed
	@echo "Listo: 'make up' y abre http://localhost:8090/docs (MCP en http://localhost:8090/mcp)"

build: ## Construye la imagen de desarrollo
	$(COMPOSE) build

up: ## Levanta API (recarga en caliente), scheduler y Postgres
	$(COMPOSE) up -d --wait api scheduler
	@echo "API: http://localhost:8090 · Swagger: /docs · MCP: /mcp · Postgres: localhost:5433"

down: ## Para el stack (conserva los datos)
	$(COMPOSE) --profile e2e down

clean: ## Para el stack y BORRA el volumen de Postgres
	$(COMPOSE) --profile e2e down -v --remove-orphans

restart: ## Reinicia API y scheduler
	$(COMPOSE) restart api scheduler

logs: ## Logs de API y scheduler
	$(COMPOSE) logs -f api scheduler

ps: ## Estado de los servicios
	$(COMPOSE) ps

shell: ## Shell dentro del contenedor de la app
	$(COMPOSE) run --rm api bash

migrate: ## Aplica migraciones
	$(COMPOSE) run --rm migrate

seed: ## Crea una API key de administración (se muestra una sola vez)
	@echo "API key de administración (guárdala; no se vuelve a mostrar):"
	@$(COMPOSE) run --rm -T --no-deps api depsentinel apikey create --name "admin-local" --scope admin

fmt: ## Formatea y corrige con ruff
	$(RUN) sh -c "ruff format . && ruff check --fix ."

lint: ## Lint (ruff) sin modificar
	$(RUN) sh -c "ruff check . && ruff format --check ."

typecheck: ## mypy estricto
	$(RUN) mypy

arch: ## Contratos de arquitectura hexagonal (import-linter)
	$(RUN) lint-imports

test: test-unit ## Alias de test-unit

test-unit: ## Tests unitarios (sin servicios externos)
	$(RUN) $(PYTEST_UNIT) -q

cov: ## Unitarios + integración con cobertura de ramas (umbral 90 %, ver pyproject)
	$(COMPOSE) up -d --wait postgres
	$(COMPOSE) run --rm -e TEST_DATABASE_URL=postgresql+asyncpg://depsentinel:depsentinel@postgres:5432/depsentinel \
		api pytest -m "not e2e and not live" --cov --cov-report=term-missing:skip-covered --cov-report=xml -q

test-integration: ## Tests contra Postgres real (BD temporal depsentinel_it)
	$(COMPOSE) up -d --wait postgres
	$(COMPOSE) run --rm -e TEST_DATABASE_URL=postgresql+asyncpg://depsentinel:depsentinel@postgres:5432/depsentinel \
		api pytest -m integration -q

test-e2e: ## Stack completo con GitHub/OSV/deps.dev simulados y receptor de webhooks
	GITHUB_API_URL=http://upstreams-stub:8081 OSV_API_URL=http://upstreams-stub:8081 \
	DEPSDEV_API_URL=http://upstreams-stub:8081 WEBHOOK_ALLOW_PRIVATE=true WATCH_MIN_INTERVAL_MINUTES=0 \
	SCHEDULER_INTERVAL_SECONDS=2 CACHE_TTL_SECONDS=0 \
	$(COMPOSE) --profile e2e up -d --wait --force-recreate api scheduler upstreams-stub webhook-sink
	$(COMPOSE) run --rm --no-deps -e E2E_BASE_URL=http://api:8090 -e E2E_STUB_URL=http://upstreams-stub:8081 \
		-e E2E_SINK_URL=http://webhook-sink:8082 api pytest -m e2e -q -p no:cacheprovider
	@echo "Vuelve a 'make up' para usar las APIs reales"

check: lint typecheck arch cov ## Lo mismo que el CI (lint + tipos + arquitectura + tests con cobertura)

audit-self: ## DepSentinel audita su propio uv.lock (dogfooding)
	$(RUN) depsentinel audit uv.lock

mcp-stdio: ## Servidor MCP por stdio (para hosts MCP locales); usa la BD del compose
	@$(COMPOSE) run --rm -T api depsentinel mcp-stdio

mcp-inspector: ## Abre MCP Inspector (Node en WSL) para probar http://localhost:8090/mcp
	npx -y @modelcontextprotocol/inspector

openapi: ## Exporta el esquema OpenAPI a docs/openapi.json
	curl -fsS http://localhost:8090/openapi.json | python3 -m json.tool > docs/openapi.json

image: ## Construye la imagen de producción local (target runtime)
	docker build --target runtime -t depsentinel:local .

prod-local: image ## "Producción" en local: compose.prod + Caddy con TLS interno en https://localhost:8443
	@test -f deploy/.env || bash deploy/scripts/make-local-env.sh deploy/.env
	$(PROD) up -d --wait caddy api scheduler
	@echo "Producción local: https://localhost:8443/healthz (CA interna de Caddy: usa curl -k)"
	@echo "API key: $(PROD) run --rm --no-deps api depsentinel apikey create --name local --scope admin"

prod-local-down: ## Para la producción local (conserva volúmenes)
	$(PROD) down

lf: ## Normaliza finales de línea a LF (si editas desde Windows)
	git ls-files -z | xargs -0 sed -i 's/\r$$//'
