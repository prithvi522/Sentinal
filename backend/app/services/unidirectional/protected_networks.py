"""Validated, cached protected-network configuration and passive direction labels."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.core.config import Settings


_database_configuration_loaded = False
_database_cidr_override: tuple[str, ...] | None = None


@dataclass(frozen=True)
class ProtectedNetworkConfiguration:
    source: str
    configured_cidrs: tuple[str, ...]
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    ipv4_prefix_index: tuple[tuple[int, frozenset[int]], ...]
    ipv6_prefix_index: tuple[tuple[int, frozenset[int]], ...]
    errors: tuple[str, ...]

    @property
    def configured(self) -> bool:
        return bool(self.configured_cidrs)

    @property
    def valid(self) -> bool:
        return not self.errors

    @property
    def status(self) -> str:
        if self.errors:
            return "invalid"
        return "enabled" if self.networks else "unconfigured"

    @property
    def network_count(self) -> int:
        return len(self.networks) if self.valid else 0

    def public_payload(self) -> dict[str, object]:
        return {
            "source": self.source,
            "configured_cidrs": list(self.configured_cidrs),
            "configuration_valid": self.valid,
            "configured": self.configured,
            "configured_entry_count": len(self.configured_cidrs),
            "network_count": self.network_count,
            "ipv4_supported": True,
            "ipv6_supported": True,
            "ipv4_configured": self.valid and any(network.version == 4 for network in self.networks),
            "ipv6_configured": self.valid and any(network.version == 6 for network in self.networks),
            "classification_available": self.valid and bool(self.networks),
            "direction_classification_status": self.status,
            "configuration_errors": list(self.errors),
            "errors": list(self.errors),
        }


@lru_cache(maxsize=32)
def _parse_cidr_list(raw_value: str, source: str) -> ProtectedNetworkConfiguration:
    entries = tuple(item.strip() for item in raw_value.split(",") if item.strip())
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    normalized_entries: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        try:
            network = ipaddress.ip_network(entry, strict=True)
        except ValueError as exc:
            errors.append(f"{entry!r} is not a valid CIDR: {exc}")
            normalized_entries.append(entry)
            continue
        normalized = str(network)
        if normalized not in seen:
            seen.add(normalized)
            networks.append(network)
            normalized_entries.append(normalized)
    def prefix_index(version: int) -> tuple[tuple[int, frozenset[int]], ...]:
        grouped: dict[int, set[int]] = {}
        for network in networks:
            if network.version == version:
                grouped.setdefault(network.prefixlen, set()).add(int(network.network_address))
        return tuple((prefix, frozenset(addresses)) for prefix, addresses in sorted(grouped.items(), reverse=True))

    return ProtectedNetworkConfiguration(
        source=source,
        configured_cidrs=tuple(normalized_entries),
        networks=tuple(networks),
        ipv4_prefix_index=prefix_index(4),
        ipv6_prefix_index=prefix_index(6),
        errors=tuple(errors),
    )


def get_protected_network_configuration(settings: Settings | None = None) -> ProtectedNetworkConfiguration:
    global_settings = settings is None
    if settings is None:
        from app.core.config import settings as application_settings
        settings = application_settings
    if global_settings and _database_configuration_loaded and _database_cidr_override is not None:
        return _parse_cidr_list(",".join(_database_cidr_override), "ADMIN_DATABASE")
    configured = settings.protected_network_cidrs
    if configured is not None:
        return _parse_cidr_list(configured, "PROTECTED_NETWORK_CIDRS")
    return _parse_cidr_list(settings.unidirectional_protected_cidrs, "UNIDIRECTIONAL_PROTECTED_CIDRS")


def set_database_protected_networks(cidrs: tuple[str, ...] | list[str] | None) -> None:
    """Activate a validated persisted override, or use environment settings when None."""
    global _database_configuration_loaded, _database_cidr_override
    _database_cidr_override = tuple(cidrs) if cidrs is not None else None
    _database_configuration_loaded = True


def load_database_protected_networks() -> None:
    """Load an administrator override once at application startup."""
    from app.db.session import SessionLocal
    from app.models.protected_network import ProtectedNetworkSetting

    db = SessionLocal()
    try:
        row = db.get(ProtectedNetworkSetting, 1)
        set_database_protected_networks(row.cidrs if row is not None else None)
    finally:
        db.close()


def classify_packet_direction(
    source_ip: str | None,
    destination_ip: str | None,
    configuration: ProtectedNetworkConfiguration | None = None,
) -> str:
    """Classify only from a valid, explicitly configured protected address set."""
    if not source_ip or not destination_ip:
        return "UNKNOWN"
    configuration = configuration or get_protected_network_configuration()
    if not configuration.valid or not configuration.networks:
        return "UNKNOWN"
    try:
        source = ipaddress.ip_address(source_ip)
        destination = ipaddress.ip_address(destination_ip)
    except ValueError:
        return "UNKNOWN"
    def protected(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        indexes = configuration.ipv4_prefix_index if address.version == 4 else configuration.ipv6_prefix_index
        address_value = int(address)
        address_bits = address.max_prefixlen
        for prefix_length, network_addresses in indexes:
            host_bits = address_bits - prefix_length
            network_address = (address_value >> host_bits) << host_bits if host_bits else address_value
            if network_address in network_addresses:
                return True
        return False

    source_protected = protected(source)
    destination_protected = protected(destination)
    if source_protected and destination_protected:
        return "INTERNAL"
    if source_protected:
        return "OUTBOUND"
    if destination_protected:
        return "INBOUND"
    return "EXTERNAL"
