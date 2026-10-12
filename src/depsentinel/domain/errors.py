"""Errores del dominio. No dependen de ningún transporte (HTTP, MCP o CLI)."""

from __future__ import annotations


class DomainError(ValueError):
    """Base de los errores de validación de reglas de negocio."""


class InvalidRepository(DomainError):
    """El identificador ``owner/repo`` o la referencia git no son válidos."""


class InvalidPackage(DomainError):
    """Ecosistema, nombre o versión de paquete no válidos."""


class InvalidLicenseExpression(DomainError):
    """La expresión SPDX no se puede analizar."""


class InvalidCvssVector(DomainError):
    """El vector CVSS no es un vector v3.x válido."""


class InvalidPolicy(DomainError):
    """La definición de la política no es válida.

    ``path`` indica el campo problemático (``licenses.deny[2]``) para que el mensaje sea accionable.
    """

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        self.message = message
        super().__init__(f"{path}: {message}" if path else message)


class InvalidSchedule(DomainError):
    """Expresión cron, zona horaria o canal de notificación no válidos."""
