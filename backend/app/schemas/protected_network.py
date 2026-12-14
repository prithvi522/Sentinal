"""Validated administrator updates for protected network CIDRs."""
from __future__ import annotations

import ipaddress

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ProtectedNetworkConfigurationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cidrs: list[str] = Field(max_length=128)

    @field_validator("cidrs")
    @classmethod
    def validate_cidrs(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for entry in values:
            value = entry.strip()
            if not value:
                raise ValueError("CIDR entries cannot be blank")
            try:
                network = ipaddress.ip_network(value, strict=True)
            except ValueError as exc:
                raise ValueError(f"{value!r} is not a valid IPv4 or IPv6 CIDR: {exc}") from exc
            canonical = str(network)
            if canonical not in normalized:
                normalized.append(canonical)
        return normalized
