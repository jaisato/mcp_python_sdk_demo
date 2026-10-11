"""Registro de herramientas tipado con Pydantic sobre el ``Server`` low-level.

El ``Server`` low-level del SDK v2 anuncia el ``input_schema`` pero NO lo aplica a los argumentos, y cualquier
excepción de un handler se convierte en un error JSON-RPC -32603 opaco que el modelo no puede interpretar. Este
registro cierra ese hueco:

- valida los argumentos con el modelo de entrada y devuelve un ``CallToolResult(is_error=True)`` legible,
- traduce los errores de aplicación (permisos, no encontrado, límites, fuentes caídas) a resultados de error,
- devuelve ``structured_content`` conforme al ``output_schema`` declarado (el ``Client`` del SDK lo verifica).
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from mcp.types import CallToolResult, TextContent, Tool, ToolAnnotations
from pydantic import BaseModel, ValidationError

from depsentinel.application.errors import ApplicationError
from depsentinel.application.ports import ProgressReporter
from depsentinel.application.security import Principal

logger = logging.getLogger(__name__)

# Por compatibilidad, el JSON estructurado también va en el texto si es pequeño (la spec lo recomienda).
_INLINE_JSON_LIMIT = 6000


@dataclass(frozen=True, slots=True)
class ToolContext:
    principal: Principal
    progress: ProgressReporter


Handler = Callable[[ToolContext, Any], Awaitable[BaseModel]]
Summarizer = Callable[[Any], str]


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    title: str
    description: str
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    handler: Handler
    summarize: Summarizer
    read_only: bool
    destructive: bool
    idempotent: bool
    open_world: bool

    def to_tool(self) -> Tool:
        return Tool(
            name=self.name,
            title=self.title,
            description=self.description,
            input_schema=self.input_model.model_json_schema(),
            output_schema=self.output_model.model_json_schema(mode="serialization"),
            annotations=ToolAnnotations(
                title=self.title,
                read_only_hint=self.read_only,
                destructive_hint=self.destructive,
                idempotent_hint=self.idempotent,
                open_world_hint=self.open_world,
            ),
        )


def error_result(message: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=message)], is_error=True)


def format_validation_error(exc: ValidationError) -> str:
    lines = []
    for error in exc.errors(include_url=False)[:10]:
        location = ".".join(str(part) for part in error["loc"]) or "(argumentos)"
        lines.append(f"- {location}: {error['msg']}")
    return "Argumentos no válidos:\n" + "\n".join(lines)


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def tool(
        self,
        *,
        name: str,
        title: str,
        description: str,
        input_model: type[BaseModel],
        output_model: type[BaseModel],
        summarize: Summarizer,
        read_only: bool = True,
        destructive: bool = False,
        idempotent: bool = True,
        open_world: bool = True,
    ) -> Callable[[Handler], Handler]:
        def register(handler: Handler) -> Handler:
            if name in self._tools:
                raise ValueError(f"herramienta duplicada: {name}")
            self._tools[name] = ToolSpec(
                name=name,
                title=title,
                description=description,
                input_model=input_model,
                output_model=output_model,
                handler=handler,
                summarize=summarize,
                read_only=read_only,
                destructive=destructive,
                idempotent=idempotent,
                open_world=open_world,
            )
            return handler

        return register

    @property
    def names(self) -> list[str]:
        return sorted(self._tools)

    def tools(self) -> list[Tool]:
        return [self._tools[name].to_tool() for name in self.names]

    def input_schema(self, name: str) -> Mapping[str, Any] | None:
        spec = self._tools.get(name)
        return spec.input_model.model_json_schema() if spec else None

    async def call(self, name: str, arguments: Mapping[str, Any] | None, context: ToolContext) -> CallToolResult:
        spec = self._tools.get(name)
        if spec is None:
            return error_result(f"Herramienta desconocida: {name!r}. Disponibles: {', '.join(self.names)}.")
        try:
            args = spec.input_model.model_validate(dict(arguments or {}))
        except ValidationError as exc:
            return error_result(format_validation_error(exc))
        try:
            output = await spec.handler(context, args)
        except ApplicationError as exc:
            return error_result(f"Error ({exc.code}): {exc.message}")
        except Exception:
            ref = uuid.uuid4().hex[:12]
            logger.exception("error inesperado en la herramienta MCP", extra={"tool": name, "ref": ref})
            return error_result(f"Error interno inesperado (ref {ref}). Inténtalo de nuevo más tarde.")
        structured = output.model_dump(mode="json")
        text = spec.summarize(output)
        payload = json.dumps(structured, ensure_ascii=False)
        if len(payload) <= _INLINE_JSON_LIMIT:
            text = f"{text}\n\nDatos estructurados:\n{payload}"
        return CallToolResult(content=[TextContent(type="text", text=text)], structured_content=structured)
