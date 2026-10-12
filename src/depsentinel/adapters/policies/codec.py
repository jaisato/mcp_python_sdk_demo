"""Políticas en YAML: carga de las integradas (empaquetadas) y (de)serialización (puerto ``PolicyCodec``)."""

from __future__ import annotations

from importlib import resources

import yaml

from depsentinel.domain.errors import InvalidPolicy
from depsentinel.domain.policy import Policy

BUILTIN_PACKAGE = "depsentinel.adapters.policies.builtin"
_MAX_POLICY_BYTES = 256_000


class YamlPolicyCodec:
    """``yaml.safe_load`` (nunca ``load``): una política puede venir de un usuario por la API."""

    def loads(self, text: str) -> Policy:
        if len(text.encode()) > _MAX_POLICY_BYTES:
            raise InvalidPolicy("", "la política es demasiado grande")
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise InvalidPolicy("", f"YAML no válido: {exc}") from None
        return Policy.from_mapping(data)

    def dumps(self, policy: Policy) -> str:
        return yaml.safe_dump(policy.to_mapping(), sort_keys=False, allow_unicode=True)


def load_builtin_policies(codec: YamlPolicyCodec | None = None) -> dict[str, Policy]:
    reader = codec or YamlPolicyCodec()
    policies: dict[str, Policy] = {}
    for entry in sorted(resources.files(BUILTIN_PACKAGE).iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".yaml"):
            policy = reader.loads(entry.read_text(encoding="utf-8"))
            policies[policy.name] = policy
    return policies
