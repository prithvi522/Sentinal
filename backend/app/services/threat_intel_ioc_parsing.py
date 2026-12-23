"""Offline parsing and conservative normalization for imported IOC records."""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PurePath
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app.schemas.threat_intelligence_ioc import CsvColumnMapping


class ThreatIntelImportError(ValueError):
    pass


@dataclass
class ParsedIocRecord:
    record_index: int
    original_record: dict[str, Any]
    original_value: str | None
    raw_ioc_type: str | None
    ioc_type: str | None
    normalized_value: str | None
    source_reference: str | None
    first_seen: datetime | None
    last_seen: datetime | None
    expires_at: datetime | None
    confidence: float | None
    severity: str | None
    validity_status: str
    parsing_status: str
    parsing_error: str | None


TYPE_ALIASES = {
    "IP": "IP", "IPV4": "IP", "IPV4_ADDRESS": "IP", "IPV4-ADDR": "IP",
    "IPV6": "IP", "IPV6_ADDRESS": "IP", "IPV6-ADDR": "IP",
    "CIDR": "CIDR", "IPV4_CIDR": "CIDR", "IPV6_CIDR": "CIDR", "NETWORK": "CIDR",
    "DOMAIN": "DOMAIN", "DOMAIN_NAME": "DOMAIN", "DOMAIN-NAME": "DOMAIN", "HOSTNAME": "DOMAIN",
    "URL": "URL", "MD5": "MD5", "SHA1": "SHA1", "SHA-1": "SHA1",
    "SHA256": "SHA256", "SHA-256": "SHA256", "JA3": "JA3", "JA3S": "JA3S", "JA4": "JA4",
}
_STIX_PATTERN = re.compile(
    r"^\[\s*(?P<object>ipv4-addr|ipv6-addr|domain-name|url|file):"
    r"(?:(?P<attribute>value)|hashes\.(?:'(?P<hash>'?[^']+)'|(?P<plain_hash>[A-Za-z0-9-]+)))"
    r"\s*=\s*'(?P<value>(?:\\.|[^'])*)'\s*\]$",
    re.IGNORECASE,
)


def _normalize_domain(value: str) -> str:
    candidate = value.strip().rstrip(".")
    if not candidate or len(candidate) > 253 or any(char in candidate for char in "/:@[]"):
        raise ValueError("invalid domain name")
    try:
        ascii_name = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("domain name is not valid IDNA") from exc
    labels = ascii_name.split(".")
    if any(not label or len(label) > 63 for label in labels):
        raise ValueError("domain name must contain valid DNS labels")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels):
        raise ValueError("domain name contains an invalid DNS label")
    return ascii_name


def _normalize_url(value: str) -> str:
    candidate = value.strip()
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must include an http or https scheme and host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded credentials are not accepted")
    host = parsed.hostname
    try:
        address = ipaddress.ip_address(host)
        normalized_host = f"[{address.compressed}]" if address.version == 6 else address.compressed
    except ValueError:
        normalized_host = _normalize_domain(host)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port") from exc
    netloc = normalized_host + (f":{port}" if port is not None else "")
    return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))


def normalize_ioc(raw_type: str | None, raw_value: Any) -> tuple[str, str]:
    if not isinstance(raw_value, str):
        raise ValueError("IOC value must be a string")
    value = raw_value.strip()
    if not value:
        raise ValueError("IOC value is empty")
    alias = TYPE_ALIASES.get((raw_type or "").strip().upper())
    if not alias:
        raise ValueError("IOC type is missing or unsupported")
    if alias == "IP":
        parsed = ipaddress.ip_address(value)
        explicit_type = (raw_type or "").strip().upper()
        if explicit_type in {"IPV4", "IPV4_ADDRESS", "IPV4-ADDR"} and parsed.version != 4:
            raise ValueError("IOC value is not an IPv4 address as declared")
        if explicit_type in {"IPV6", "IPV6_ADDRESS", "IPV6-ADDR"} and parsed.version != 6:
            raise ValueError("IOC value is not an IPv6 address as declared")
        return ("IPV4" if parsed.version == 4 else "IPV6", parsed.compressed.lower())
    if alias == "CIDR":
        network = ipaddress.ip_network(value, strict=False)
        return "CIDR", network.with_prefixlen.lower()
    if alias == "DOMAIN":
        return alias, _normalize_domain(value)
    if alias == "URL":
        return alias, _normalize_url(value)
    if alias in {"MD5", "SHA1", "SHA256"}:
        expected_length = {"MD5": 32, "SHA1": 40, "SHA256": 64}[alias]
        if not re.fullmatch(r"[0-9a-fA-F]+", value) or len(value) != expected_length:
            raise ValueError(f"{alias} must be exactly {expected_length} hexadecimal characters")
        return alias, value.lower()
    if alias in {"JA3", "JA3S"}:
        if not re.fullmatch(r"[0-9a-fA-F]{32}", value):
            raise ValueError(f"{alias} fingerprint must be 32 hexadecimal characters")
        return alias, value.lower()
    if alias == "JA4":
        if len(value) > 128 or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError("JA4 fingerprint contains unsupported characters")
        return alias, value.lower()
    raise ValueError("IOC type is unsupported")


def _timestamp(value: Any, field_name: str) -> datetime | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field_name} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def _confidence(value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ValueError("confidence must be a supplied number between 0 and 100")
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("confidence must be a supplied number between 0 and 100") from exc
    if not 0 <= parsed <= 100:
        raise ValueError("confidence must be between 0 and 100 as provided by the source")
    return parsed


def _extract_stix(record: dict[str, Any]) -> tuple[str | None, str | None]:
    pattern = record.get("pattern")
    if not isinstance(pattern, str):
        return None, None
    match = _STIX_PATTERN.fullmatch(pattern.strip())
    if not match:
        return None, None
    object_type = match.group("object").lower()
    if object_type in {"ipv4-addr", "ipv6-addr", "domain-name", "url"}:
        value = match.group("value").replace("\\'", "'").replace("\\\\", "\\")
        if object_type in {"ipv4-addr", "ipv6-addr"} and "/" in value:
            return "CIDR", value
        return {"ipv4-addr": "IPV4", "ipv6-addr": "IPV6", "domain-name": "DOMAIN", "url": "URL"}[object_type], value
    hash_name = (match.group("hash") or match.group("plain_hash") or "").strip("' ").upper().replace("-", "")
    value = match.group("value").replace("\\'", "'").replace("\\\\", "\\")
    if hash_name in {"MD5", "SHA1", "SHA256"}:
        return hash_name, value
    return None, None


def _record_from_dict(index: int, raw: dict[str, Any], *, source_format: str,
                      csv_mapping: dict[str, str] | None = None) -> ParsedIocRecord:
    record = dict(raw)
    if csv_mapping is not None:
        mapped = {field: record.get(column) for field, column in csv_mapping.items()}
        raw_type = mapped.get("ioc_type")
        raw_value = mapped.get("value")
        source_reference = mapped.get("source_reference")
        first_seen_value = mapped.get("first_seen")
        last_seen_value = mapped.get("last_seen")
        expires_value = mapped.get("expires_at")
        confidence_value = mapped.get("confidence")
        severity_value = mapped.get("severity")
    elif source_format == "STIX":
        raw_type, raw_value = _extract_stix(record)
        source_reference = record.get("id")
        first_seen_value = record.get("first_seen")
        if source_format == "STIX":
            first_seen_value = record.get("valid_from") or first_seen_value
        last_seen_value = record.get("last_seen")
        expires_value = record.get("valid_until") or record.get("expires_at")
        confidence_value = record.get("confidence")
        severity_value = record.get("severity") or record.get("x_severity")
    else:
        raw_type = record.get("ioc_type") or record.get("type") or record.get("indicator_type")
        raw_value = record.get("value") or record.get("indicator") or record.get("observable_value")
        if not raw_type:
            for field, kind in (("ipv4", "IPV4"), ("ipv6", "IPV6"), ("cidr", "CIDR"), ("domain", "DOMAIN"), ("url", "URL"),
                                ("md5", "MD5"), ("sha1", "SHA1"), ("sha256", "SHA256"),
                                ("ja3", "JA3"), ("ja3s", "JA3S"), ("ja4", "JA4")):
                if record.get(field) is not None:
                    raw_type, raw_value = kind, record[field]
                    break
        source_reference = record.get("source_reference") or record.get("reference") or record.get("id")
        first_seen_value = record.get("first_seen")
        last_seen_value = record.get("last_seen")
        expires_value = record.get("expires_at") or record.get("expires")
        confidence_value = record.get("confidence")
        severity_value = record.get("severity")

    original_value = raw_value if isinstance(raw_value, str) else None
    raw_type_text = str(raw_type) if raw_type is not None else None
    try:
        ioc_type, normalized = normalize_ioc(raw_type_text, raw_value)
        first_seen = _timestamp(first_seen_value, "first_seen")
        last_seen = _timestamp(last_seen_value, "last_seen")
        expires_at = _timestamp(expires_value, "expires_at")
        confidence = _confidence(confidence_value)
        if severity_value is not None and not isinstance(severity_value, str):
            raise ValueError("severity must be a string supplied by the source")
        severity = severity_value.strip()[:64] if isinstance(severity_value, str) and severity_value.strip() else None
        return ParsedIocRecord(index, record, original_value, raw_type_text, ioc_type, normalized,
                               str(source_reference)[:2048] if source_reference is not None else None,
                               first_seen, last_seen, expires_at, confidence, severity, "VALID", "PARSED", None)
    except (ValueError, TypeError, OverflowError) as exc:
        return ParsedIocRecord(index, record, original_value, raw_type_text, None, None,
                               str(source_reference)[:2048] if source_reference is not None else None,
                               None, None, None, None, None, "INVALID", "INVALID", str(exc)[:1000])


def _format_from_name(file_name: str, requested_format: str, data: bytes) -> str:
    requested = requested_format.upper()
    if requested != "AUTO":
        return requested
    suffix = PurePath(file_name).suffix.lower()
    if suffix == ".csv":
        return "CSV"
    if suffix in {".stix", ".stix.json", ".json"}:
        try:
            payload = json.loads(data.decode("utf-8-sig"))
            if isinstance(payload, dict) and payload.get("type") == "bundle":
                return "STIX"
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
        return "JSON"
    raise ThreatIntelImportError("Unable to determine import format; select STIX, JSON, or CSV explicitly.")


def parse_import(data: bytes, *, file_name: str, requested_format: str,
                 csv_mapping: CsvColumnMapping | None, max_records: int) -> tuple[str, list[ParsedIocRecord]]:
    if not data:
        raise ThreatIntelImportError("Uploaded intelligence file is empty.")
    source_format = _format_from_name(file_name, requested_format, data)
    try:
        if source_format == "CSV":
            if csv_mapping is None:
                raise ThreatIntelImportError("CSV import requires an administrator supplied column mapping.")
            text = data.decode("utf-8-sig")
            reader = csv.DictReader(io.StringIO(text, newline=""))
            if not reader.fieldnames:
                raise ThreatIntelImportError("CSV file does not contain a header row.")
            missing_columns = [column for column in csv_mapping.model_dump(exclude_none=True).values() if column not in reader.fieldnames]
            if missing_columns:
                raise ThreatIntelImportError("CSV mapping references missing columns: " + ", ".join(sorted(set(missing_columns))))
            raw_records = list(reader)
            if len(raw_records) > max_records:
                raise ThreatIntelImportError(f"Import exceeds configured maximum of {max_records} records.")
            parsed = [_record_from_dict(index, row, source_format="CSV", csv_mapping=csv_mapping.model_dump(exclude_none=True))
                      for index, row in enumerate(raw_records)]
            return source_format, parsed
        payload = json.loads(data.decode("utf-8-sig"))
    except ThreatIntelImportError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, csv.Error) as exc:
        raise ThreatIntelImportError(f"File is not valid {source_format} data: {exc}") from exc

    if source_format == "STIX":
        if not isinstance(payload, dict) or payload.get("type") != "bundle" or payload.get("spec_version") not in {None, "2.0", "2.1"}:
            raise ThreatIntelImportError("STIX input must be a STIX 2.0 or 2.1 bundle JSON object.")
        raw_records = payload.get("objects")
        if not isinstance(raw_records, list):
            raise ThreatIntelImportError("STIX bundle objects must be a JSON array.")
        raw_records = [item for item in raw_records if isinstance(item, dict) and item.get("type") == "indicator"]
    elif source_format == "JSON":
        if isinstance(payload, list):
            raw_records = payload
        elif isinstance(payload, dict):
            raw_records = payload.get("iocs", payload.get("indicators", [payload]))
        else:
            raise ThreatIntelImportError("JSON IOC input must be an object or array.")
        if not isinstance(raw_records, list):
            raise ThreatIntelImportError("JSON iocs/indicators member must be an array.")
    else:
        raise ThreatIntelImportError(f"Unsupported intelligence format {source_format!r}.")

    if len(raw_records) > max_records:
        raise ThreatIntelImportError(f"Import exceeds configured maximum of {max_records} records.")
    parsed = [_record_from_dict(index, item if isinstance(item, dict) else {}, source_format=source_format)
              for index, item in enumerate(raw_records)]
    return source_format, parsed

