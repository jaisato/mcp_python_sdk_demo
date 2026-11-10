"""Envío de alertas (puerto ``Notifier``): webhook genérico firmado y Slack (incoming webhook)."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any

import httpx2

from depsentinel.adapters.http import Retrier
from depsentinel.adapters.notify.ssrf import UrlGuard
from depsentinel.application.codec import finding_to_dict
from depsentinel.application.errors import InvalidInput, UpstreamError
from depsentinel.domain.watch import Alert, Channel, ChannelKind

SIGNATURE_HEADER = "X-DepSentinel-Signature"
TIMESTAMP_HEADER = "X-DepSentinel-Timestamp"
EVENT_HEADER = "X-DepSentinel-Event"
DELIVERY_HEADER = "X-DepSentinel-Delivery"
# IP validadas que se prueban en cada intento de envío. Cada una que no contesta gasta el plazo de conexión
# entero, y cuántas devuelve el DNS lo decide quien controla el dominio del destino.
MAX_PINNED_ADDRESSES = 4


def sign(secret: str, timestamp: str, body: bytes) -> str:
    """Firma ``sha256=<hex>`` de ``"{timestamp}.{body}"``. El receptor debe recalcularla con comparación en tiempo
    constante y rechazar timestamps de más de 5 minutos (evita reenvíos)."""
    mac = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return f"sha256={mac.hexdigest()}"


def alert_payload(alert: Alert) -> dict[str, Any]:
    return {
        "event": "watch.alert",
        "watch_id": alert.watch_id,
        "repository": alert.repository,
        "ref": alert.ref,
        "audit_id": alert.audit_id,
        "verdict": alert.verdict.value,
        "previous_verdict": alert.previous_verdict.value if alert.previous_verdict else None,
        "risk": {"score": alert.risk.score, "grade": alert.risk.grade},
        "new_findings": [finding_to_dict(f) for f in alert.new_findings[:50]],
        "new_findings_total": len(alert.new_findings),
        "resolved_findings_total": alert.resolved_count,
        "report_url": alert.report_url,
        "created_at": alert.created_at.isoformat(),
        "title": alert.title,
    }


def pinned_request(url: str, address: str | None) -> tuple[str, dict[str, str], dict[str, Any]]:
    """URL, cabeceras y extensiones para enviar a ``address`` sin que el cliente vuelva a resolver ``url``.

    La URL apunta a la IP ya validada; ``Host`` conserva el nombre original y la extensión ``sni_hostname`` hace
    que el handshake TLS lo envíe y verifique el certificado contra él, no contra la IP. Sin ``address``
    (``allow_private`` en desarrollo) se envía a la URL tal cual.

    ``Connection: close`` es parte del fijado: el pool del cliente agrupa las conexiones por el origen de la URL,
    que aquí es la IP, y no mira ``sni_hostname``. Una conexión que quedara abierta, verificada con el certificado
    de un nombre, serviría la siguiente alerta para otro nombre que resuelva a la misma IP sin comprobar el suyo.
    """
    if address is None:
        return url, {}, {}
    parsed = httpx2.URL(url)
    headers = {
        # ``netloc`` es lo que el cliente pondría en Host: el nombre (IDNA), el puerto si no es el de por defecto
        # y los corchetes de un literal IPv6.
        "Host": parsed.netloc.decode("ascii"),
        "Connection": "close",
    }
    return str(parsed.copy_with(host=address)), headers, {"sni_hostname": parsed.raw_host.decode("ascii")}


def slack_payload(alert: Alert) -> dict[str, Any]:
    text = alert.summary(limit=10)
    return {
        "text": alert.title,
        "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}}],
    }


class ChannelNotifier:
    def __init__(self, client: httpx2.AsyncClient, retrier: Retrier, guard: UrlGuard, *, signing_secret: str) -> None:
        self._client = client
        self._retrier = retrier
        self._guard = guard
        self._secret = signing_secret

    async def validate(self, channel: Channel) -> None:
        await self._guard.check(channel.url)

    async def send(self, channel: Channel, alert: Alert) -> None:
        try:
            addresses = await self._guard.resolve(channel.url)
        except InvalidInput as exc:
            raise UpstreamError(channel.kind.value, exc.message) from None
        # Una URL por IP validada: si no se logra conectar a una se pasa a la siguiente sin volver a resolver el
        # nombre. Host, SNI y Connection salen de la URL original y son los mismos para todas.
        pinned: list[str | None] = list(addresses[:MAX_PINNED_ADDRESSES]) if addresses else [None]
        targets = [pinned_request(channel.url, address) for address in pinned]
        target, pin_headers, extensions = targets[0]
        if channel.kind is ChannelKind.SLACK:
            body = json.dumps(slack_payload(alert)).encode()
            headers = {"Content-Type": "application/json"}
        else:
            body = json.dumps(alert_payload(alert), ensure_ascii=False).encode()
            timestamp = str(int(time.time()))
            headers = {
                "Content-Type": "application/json",
                EVENT_HEADER: "watch.alert",
                DELIVERY_HEADER: str(uuid.uuid4()),
                TIMESTAMP_HEADER: timestamp,
                SIGNATURE_HEADER: sign(self._secret, timestamp, body),
            }
        headers.update(pin_headers)
        response = await self._retrier.send(
            self._client,
            "POST",
            target,
            source=channel.kind.value,
            fallback_urls=[url for url, _, _ in targets[1:]],
            content=body,
            headers=headers,
            extensions=extensions,
        )
        if response.status_code >= 300:
            raise UpstreamError(channel.kind.value, f"el destino respondió HTTP {response.status_code}")
