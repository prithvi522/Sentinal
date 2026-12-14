from types import SimpleNamespace

from app.services.unidirectional.protected_networks import (
    classify_packet_direction,
    get_protected_network_configuration,
)


def _settings(protected, legacy=""):
    return SimpleNamespace(
        protected_network_cidrs=protected,
        unidirectional_protected_cidrs=legacy,
    )


def test_ipv4_ipv6_multiple_networks_and_all_directions():
    config = get_protected_network_configuration(
        _settings("192.0.2.0/24, 2001:db8:2::/48")
    )

    assert config.valid is True
    assert config.network_count == 2
    assert classify_packet_direction("192.0.2.5", "198.51.100.1", config) == "OUTBOUND"
    assert classify_packet_direction("203.0.113.1", "2001:db8:2::10", config) == "INBOUND"
    assert classify_packet_direction("192.0.2.8", "2001:db8:2::11", config) == "INTERNAL"
    assert classify_packet_direction("198.51.100.1", "203.0.113.2", config) == "EXTERNAL"


def test_missing_addresses_and_unconfigured_networks_remain_unknown():
    unconfigured = get_protected_network_configuration(_settings(""))
    assert unconfigured.status == "unconfigured"
    assert classify_packet_direction("192.0.2.1", "198.51.100.2", unconfigured) == "UNKNOWN"
    assert classify_packet_direction(None, "198.51.100.2", unconfigured) == "UNKNOWN"

    configured = get_protected_network_configuration(_settings("192.0.2.0/24"))
    assert classify_packet_direction("192.0.2.1", None, configured) == "UNKNOWN"
    assert classify_packet_direction("not-an-ip", "198.51.100.2", configured) == "UNKNOWN"


def test_invalid_cidr_is_reported_and_never_used_for_classification():
    config = get_protected_network_configuration(_settings("192.0.2.5/24"))

    assert config.valid is False
    assert config.status == "invalid"
    assert config.network_count == 0
    assert "192.0.2.5/24" in config.errors[0]
    assert classify_packet_direction("192.0.2.5", "198.51.100.1", config) == "UNKNOWN"


def test_legacy_setting_is_used_only_when_new_setting_is_absent():
    fallback = get_protected_network_configuration(
        _settings(None, "2001:db8:3::/48")
    )
    assert fallback.source == "UNIDIRECTIONAL_PROTECTED_CIDRS"
    assert classify_packet_direction("2001:db8:3::1", "2001:db8:4::1", fallback) == "OUTBOUND"

    explicit_empty = get_protected_network_configuration(_settings("", "192.0.2.0/24"))
    assert explicit_empty.source == "PROTECTED_NETWORK_CIDRS"
    assert explicit_empty.status == "unconfigured"
