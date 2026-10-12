"""Receptor de webhooks para los tests e2e: verifica la firma HMAC y guarda lo recibido."""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any

from fastapi import FastAPI, Request

app = FastAPI(title="Receptor de webhooks de pruebas")
received: list[dict[str, Any]] = []


def _valid(secret: str, timestamp: str, body: bytes, signature: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


@app.post("/hooks/{name}")
async def hook(name: str, request: Request) -> dict[str, str]:
    body = await request.body()
    secret = os.environ.get("WEBHOOK_SIGNING_SECRET", "")
    signature = request.headers.get("x-depsentinel-signature", "")
    timestamp = request.headers.get("x-depsentinel-timestamp", "")
    received.append(
        {
            "hook": name,
            "event": request.headers.get("x-depsentinel-event"),
            "signature_valid": bool(secret) and _valid(secret, timestamp, body, signature),
            "payload": await request.json(),
        }
    )
    return {"status": "received"}


@app.get("/received")
async def list_received() -> list[dict[str, Any]]:
    return received


@app.delete("/received")
async def clear() -> dict[str, str]:
    received.clear()
    return {"status": "cleared"}


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}
