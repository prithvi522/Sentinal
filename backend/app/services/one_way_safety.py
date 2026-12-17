"""Read-only software evidence collection for SIH26145 one-way safety reviews.

This module never opens sockets, sends packets, launches probes, or starts workers.
It parses source with ``ast``, reads application configuration, and snapshots the
existing services' status APIs. Hardware status is recorded through a separate
administrator review workflow and is never inferred by software checks.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from sqlalchemy import text
from app.models.one_way_safety import (
    SafetyAuditEvent,
    SafetyHardwareEvidence,
    SafetyHardwareReview,
    SafetyVerificationRun,
)
from app.models.user import User


DISCLAIMER = (
    "Software-level verification is not independent proof of physical data-diode "
    "isolation or hardware certification."
)
SCANNER_VERSION = "one-way-static-ast-v1"

COMPONENTS: tuple[dict[str, Any], ...] = (
    {"id": "FEATURE1", "name": "Passive capture, PCAP ingestion and parsing", "plane": "MONITORING_DATA_PLANE",
     "files": ["backend/app/services/realtime/manager.py", "backend/app/services/unidirectional/ingestion.py", "backend/app/services/unidirectional/pcap.py", "backend/app/api/v1/endpoints/traffic_ingestion.py"],
     "boundary": "Scapy AsyncSniffer receives from an explicitly allow-listed interface; offline upload is read through PcapReader and metadata is persisted. No transmit sink is passed to the capture manager."},
    {"id": "FEATURE2", "name": "Flow and feature extraction", "plane": "MONITORING_DATA_PLANE",
     "files": ["backend/app/services/unidirectional/features.py", "backend/app/services/unidirectional/feature_vectors.py"],
     "boundary": "Consumes packet metadata and produces feature records in process."},
    {"id": "FEATURE3", "name": "DDoS detection", "plane": "MONITORING_DATA_PLANE", "files": ["backend/app/services/unidirectional/ddos_detection.py"], "boundary": "Consumes observed packet/flow metadata and persists detection output."},
    {"id": "FEATURE4", "name": "Reconnaissance detection", "plane": "MONITORING_DATA_PLANE", "files": ["backend/app/services/unidirectional/recon_detection.py"], "boundary": "Consumes observed packet/flow metadata and persists detection output."},
    {"id": "FEATURE5", "name": "Botnet C2 detection", "plane": "MONITORING_DATA_PLANE", "files": ["backend/app/services/unidirectional/botnet_detection.py"], "boundary": "Consumes observed packet/flow metadata and persists detection output."},
    {"id": "FEATURE6", "name": "DGA and DNS detection", "plane": "MONITORING_DATA_PLANE", "files": ["backend/app/services/unidirectional/dns_detection.py"], "boundary": "Analyzes DNS evidence already present in capture metadata; it is not an active resolver."},
    {"id": "FEATURE7", "name": "Encrypted traffic metadata analysis", "plane": "MONITORING_DATA_PLANE", "files": ["backend/app/services/unidirectional/encrypted_traffic.py", "backend/app/services/unidirectional/encrypted_protocols.py"], "boundary": "Parses observed transport metadata and TLS/QUIC evidence in process."},
    {"id": "FEATURE8", "name": "Data exfiltration detection", "plane": "MONITORING_DATA_PLANE", "files": ["backend/app/services/unidirectional/exfiltration_detection.py"], "boundary": "Analyzes observed flow metadata; no response or mitigation operation is part of this service."},
    {"id": "FEATURE9", "name": "Hybrid AI/ML inference", "plane": "MONITORING_DATA_PLANE", "files": ["backend/app/services/unidirectional/ai_ml_engine.py", "backend/app/services/unidirectional/model_inference.py", "backend/app/services/unidirectional/ml.py"], "boundary": "The SIH inference path consumes feature records and uses the configured model/runtime. External model services are not inferred safe by this inventory."},
    {"id": "FEATURE10", "name": "Threat intelligence IOC correlation", "plane": "MONITORING_DATA_PLANE", "files": ["backend/app/services/sih_threat_intelligence.py", "backend/app/api/v1/endpoints/threat_intelligence_ioc.py"], "boundary": "SIH feeds and correlation operate on locally imported IOC records; source states no mandatory external lookups. The separate legacy reputation service is listed under management integrations."},
    {"id": "FEATURE11", "name": "Incident management and evidence", "plane": "MONITORING_DATA_PLANE", "files": ["backend/app/services/incident_management.py", "backend/app/api/v1/endpoints/incident_management.py"], "boundary": "Correlates stored SIH evidence and writes incident records through the application database."},
    {"id": "FEATURE12", "name": "Performance evaluation", "plane": "MONITORING_DATA_PLANE", "files": ["backend/app/services/performance_evaluation.py", "backend/app/api/v1/endpoints/performance_evaluation.py"], "boundary": "Explicit benchmark action reads retained capture metadata or samples an already-active sensor; it does not start capture. Source includes a fixed local git revision subprocess call."},
)

TRUST_BOUNDARIES: tuple[dict[str, str], ...] = (
    {"id": "monitoring_data_plane", "classification": "MONITORING_DATA_PLANE", "components": "Features 1–12", "description": "Passive capture and stored/offline packet processing, extraction, detection, inference, IOC correlation, incident evidence and benchmark analysis. This application boundary does not prove a receive-only NIC or physical isolation."},
    {"id": "application_management_plane", "classification": "MANAGEMENT_PLANE", "components": "FastAPI HTTP/WebSocket listeners, authentication/RBAC, administrator actions, dashboard and health endpoints", "description": "Expected inbound browser/application sessions. Server WebSocket messages are responses on client-established sessions, not connections to monitored endpoints. Current checked-in Docker Compose publishes backend 8000, PostgreSQL 5432, and frontend 5173; Dockerfile/development launcher bind the backend to 0.0.0.0. Actual reachability and firewall exposure still require host/deployment review."},
    {"id": "database_storage", "classification": "MANAGEMENT_PLANE_STORAGE", "components": "SQLAlchemy database engine and persisted metadata/configuration", "description": "Application database connection. This review reports backend type and a local SELECT 1 result without exposing connection strings or credentials."},
    {"id": "external_reputation", "classification": "MANAGEMENT_EXTERNAL_INTEGRATION_REQUIRES_REVIEW", "components": "Legacy ThreatIntelligence.enrich_ip/analyze_indicator", "description": "When provider settings are present, calls VirusTotal, AbuseIPDB, Shodan and/or a configurable ThreatFox URL. Call sites are legacy intelligence/dashboard/threat-hunter workflows, not the SIH Feature 10 local IOC correlation engine. Indicator data may leave the host; the configurable endpoint is not constrained to an external trust domain."},
    {"id": "local_ai_integration", "classification": "UNCLASSIFIED", "components": "local_ai.summarize_with_ollama", "description": "Optional HTTP client uses OLLAMA_BASE_URL, but no in-repository call site was found during this review. A configured URL or dynamic invocation requires operator review; its destination and data handling are not established here."},
)

EXCLUDED_DIRECTORY_NAMES = {
    ".git", ".vexp", "__pycache__", "node_modules", "dist", "build", ".pytest_cache", ".test-cache",
}
PACKET_SEND_NAMES = {
    "sendp", "sendpfast", "sr", "sr1", "srp", "srp1", "srloop", "srploop", "send_packet", "inject", "inject_packet",
}
SCAPY_SEND_NAMES = PACKET_SEND_NAMES | {"send"}
SOCKET_SEND_NAMES = {"send", "sendall", "sendto", "sendmsg", "write"}
SOCKET_CONNECT_NAMES = {"connect", "create_connection", "create_server", "open_connection"}
HTTP_METHOD_NAMES = {"request", "get", "post", "put", "patch", "delete", "head", "options"}
DNS_LOOKUP_NAMES = {"gethostbyname", "gethostbyname_ex", "getaddrinfo", "getnameinfo"}
DIRECT_CALL_PREFIXES = ("httpx.", "requests.", "urllib.request.", "socket.", "asyncio.", "websockets.", "dns.")


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _capture_error_summary(value: Any) -> dict[str, Any]:
    if not value:
        return {"present": False, "category": None, "details": None}
    first = str(value).split(":", 1)[0].strip()
    category = first if first.endswith(("Error", "Exception")) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,60}", first) else "CaptureError"
    return {"present": True, "category": category, "details": "Capture error details are redacted from the persisted report."}


def _safe_provider_reason(value: Any) -> str | None:
    if not value:
        return None
    reason = str(value).strip()
    safe_prefixes = (
        "No supported Scapy packet capture provider was detected on ",
        "No passive capture interfaces are configured in UNIDIRECTIONAL_ALLOWED_INTERFACES",
        "Configured interfaces were not found on this host",
    )
    if reason.startswith(safe_prefixes):
        return reason[:240]
    match = re.match(r"^(Capture provider check failed|Unable to enumerate local interfaces):\s*([A-Za-z][A-Za-z0-9_]{0,60})", reason)
    if match:
        return f"{match.group(1)}: {match.group(2)}; diagnostic details redacted."
    return "Provider status is unavailable; diagnostic details redacted."


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


class _CallScanner(ast.NodeVisitor):
    def __init__(self, relative_path: str, client_names: set[str], socket_object_names: set[str], imported_names: dict[str, str]):
        self.relative_path = relative_path
        self.client_names = client_names
        self.socket_object_names = socket_object_names
        self.imported_names = imported_names
        self.function_stack: list[str] = []
        self.findings: list[dict[str, Any]] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.function_stack.append(node.name)
        self.generic_visit(node)
        self.function_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def _add(self, node: ast.AST, api: str, kind: str) -> None:
        self.findings.append({
            "category": kind,
            "api": api,
            "source_reference": f"{self.relative_path}:{getattr(node, 'lineno', 1)}",
            "function": self.function_stack[-1] if self.function_stack else "module scope",
        })

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        resolved = self._resolve(name)
        leaf = resolved.rsplit(".", 1)[-1]
        imported = self.imported_names.get(name, self.imported_names.get(leaf, ""))

        if leaf in PACKET_SEND_NAMES or any(resolved.endswith(f".{api}") for api in PACKET_SEND_NAMES) \
                or imported.startswith(("scapy.all.", "scapy.sendrecv.")) and imported.rsplit(".", 1)[-1] in SCAPY_SEND_NAMES:
            self._add(node, name or imported, "PACKET_TRANSMISSION_CAPABILITY")
        elif resolved in {"socket.socket", "socket.SocketType"} or imported in {"socket.socket", "socket.SocketType"}:
            self._add(node, name or imported, "ACTIVE_CONNECTION_CAPABILITY")
        elif leaf in SOCKET_SEND_NAMES and (
            "socket" in resolved.lower() or imported.startswith("socket.")
            or isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.socket_object_names
        ):
            self._add(node, name, "SOCKET_OUTPUT_CAPABILITY")
        elif leaf in DNS_LOOKUP_NAMES and resolved.startswith(("socket.", "dns.")):
            self._add(node, name, "DNS_LOOKUP_CAPABILITY")
        elif leaf in SOCKET_CONNECT_NAMES and (
            resolved.startswith(("socket.", "asyncio.", "websockets."))
            or imported.startswith(("socket.", "asyncio.", "websockets."))
        ):
            self._add(node, name, "ACTIVE_CONNECTION_CAPABILITY")
        elif resolved.startswith(("httpx.", "requests.", "urllib.request.")) and (
            leaf in HTTP_METHOD_NAMES or leaf in {"AsyncClient", "Client", "Session", "urlopen"}
        ):
            self._add(node, name, "HTTP_CLIENT_CAPABILITY")
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) \
                and node.func.value.id in self.client_names and leaf in HTTP_METHOD_NAMES:
            self._add(node, f"configured HTTP client .{leaf}()", "HTTP_REQUEST")
        elif resolved.startswith("dns.") and leaf in {"resolve", "query", "resolve_address"}:
            self._add(node, name, "DNS_LOOKUP_CAPABILITY")
        elif (
            resolved.startswith("subprocess.") and leaf in {"run", "Popen", "call", "check_call", "check_output"}
            or resolved in {"os.system", "os.popen", "asyncio.create_subprocess_exec", "asyncio.create_subprocess_shell"}
        ):
            self._add(node, name, "SUBPROCESS_CAPABILITY")
        elif leaf in {"AsyncSniffer", "sniff", "PcapReader", "RawPcapReader"}:
            self._add(node, name, "PASSIVE_CAPTURE_OR_OFFLINE_READER")
        elif leaf == "send_json" and "websocket" in name.lower():
            self._add(node, name, "BOUND_MANAGEMENT_SESSION_RESPONSE")

        self.generic_visit(node)

    def _resolve(self, name: str) -> str:
        if name in self.imported_names:
            return self.imported_names[name]
        for alias, module in self.imported_names.items():
            if name.startswith(alias + "."):
                return module + name[len(alias):]
        return name


def _imports_clients_and_sockets(tree: ast.Module) -> tuple[dict[str, str], set[str], set[str]]:
    imports: dict[str, str] = {}
    clients: set[str] = set()
    sockets: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                imports[item.asname or item.name.split(".")[0]] = item.name
        elif isinstance(node, ast.ImportFrom):
            for item in node.names:
                imports[item.asname or item.name] = f"{node.module or ''}.{item.name}".strip(".")
    def resolve(name: str) -> str:
        if name in imports:
            return imports[name]
        for alias, module in imports.items():
            if name.startswith(alias + "."):
                return module + name[len(alias):]
        return name

    for node in ast.walk(tree):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                context = resolve(_dotted(item.context_expr))
                if context.endswith(("AsyncClient", "Client", "Session")) and item.optional_vars is not None:
                    if isinstance(item.optional_vars, ast.Name):
                        clients.add(item.optional_vars.id)
                if context in {"socket.socket", "socket.SocketType"} and isinstance(item.optional_vars, ast.Name):
                    sockets.add(item.optional_vars.id)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            if isinstance(value, ast.Call):
                call = resolve(_dotted(value.func))
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if call in {"socket.socket", "socket.SocketType"}:
                    sockets.update(target.id for target in targets if isinstance(target, ast.Name))
                elif call.endswith(("AsyncClient", "Client", "Session")):
                    clients.update(target.id for target in targets if isinstance(target, ast.Name))
    return imports, clients, sockets


def _classify_finding(finding: dict[str, Any]) -> tuple[str, str]:
    reference = finding["source_reference"]
    category = finding["category"]
    if "threat_intelligence.py:" in reference and category in {"HTTP_REQUEST", "HTTP_CLIENT_CAPABILITY"}:
        return (
            "MANAGEMENT_EXTERNAL_INTEGRATION_REQUIRES_REVIEW",
            "Legacy intelligence/dashboard/hunter call paths can submit an observed public IP or domain to configured third-party APIs. ThreatFox accepts a configured endpoint URL; the code does not constrain it to an external host. No call is made by this audit.",
        )
    if "local_ai.py:" in reference and category in {"HTTP_REQUEST", "HTTP_CLIENT_CAPABILITY"}:
        return (
            "UNCLASSIFIED_OPTIONAL_HTTP_INTEGRATION",
            "The helper targets OLLAMA_BASE_URL. No in-repository call site was located; configured destination and data handling require operator review. No call is made by this audit.",
        )
    if "performance_evaluation.py:" in reference and category == "SUBPROCESS_CAPABILITY":
        return (
            "MANAGEMENT_LOCAL_REVISION_LOOKUP",
            "The existing call reads the local git revision with a constant git command, shell disabled, and a repository working directory; it is not an outbound network API. Static review cannot prove subprocess environment integrity.",
        )
    if category == "BOUND_MANAGEMENT_SESSION_RESPONSE":
        return (
            "MANAGEMENT_RESPONSE_ON_ESTABLISHED_SESSION",
            "This is server output over a WebSocket accepted by an application endpoint; it does not select or connect to a monitored endpoint. Listener exposure depends on deployment configuration.",
        )
    if category == "PASSIVE_CAPTURE_OR_OFFLINE_READER":
        return ("PASSIVE_READ_PATH", "Capture reader/sniffer capability; source inspection does not establish receive-only hardware behavior.")
    if category in {"PACKET_TRANSMISSION_CAPABILITY", "ACTIVE_CONNECTION_CAPABILITY", "SOCKET_OUTPUT_CAPABILITY", "DNS_LOOKUP_CAPABILITY", "HTTP_REQUEST", "HTTP_CLIENT_CAPABILITY"}:
        return ("UNCLASSIFIED", "Network-capable API reference needs a reviewed call-path and trust-boundary classification.")
    if category == "SUBPROCESS_CAPABILITY":
        return ("PROCESS_LAUNCH_REQUIRES_REVIEW", "Subprocess can execute local programs; inspect the command and reachability. This finding does not prove network communication.")
    return ("UNCLASSIFIED", "No reviewed rule applies to this source reference.")


def scan_source_tree(source_root: Path | None = None) -> dict[str, Any]:
    """Deterministic AST scan of application source; read-only and exclusion-aware."""
    repo_root = Path(__file__).resolve().parents[3]
    root = source_root or repo_root / "backend" / "app"
    root = Path(root).resolve()
    files: list[Path] = []
    for path in root.rglob("*.py"):
        try:
            relative_parts = path.relative_to(root).parts
        except ValueError:
            continue
        if any(part in EXCLUDED_DIRECTORY_NAMES or part.startswith(".") for part in relative_parts):
            continue
        files.append(path)

    findings: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in sorted(files, key=lambda item: item.as_posix().casefold()):
        relative = path.relative_to(repo_root).as_posix() if path.is_relative_to(repo_root) else path.relative_to(root).as_posix()
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=relative)
        except (OSError, UnicodeError, SyntaxError) as exc:
            errors.append({"source_reference": relative, "reason": f"{type(exc).__name__}: source could not be parsed/read"})
            continue
        imports, clients, sockets = _imports_clients_and_sockets(tree)
        visitor = _CallScanner(relative, clients, sockets, imports)
        visitor.visit(tree)
        for finding in visitor.findings:
            classification, explanation = _classify_finding(finding)
            findings.append({**finding, "classification": classification, "explanation": explanation})

    findings.sort(key=lambda item: (item["source_reference"].casefold(), item["category"], item["api"]))
    errors.sort(key=lambda item: item["source_reference"].casefold())
    return {
        "method": "Read-only Python AST call-site inspection; no imports, code execution, DNS, sockets, HTTP, packet send, or subprocess calls performed by scanner.",
        "scanner_version": SCANNER_VERSION,
        "source_root": root.as_posix(),
        "files_scanned": len(files),
        "exclusions": sorted(EXCLUDED_DIRECTORY_NAMES),
        "findings": findings,
        "parse_errors": errors,
        "limitations": [
            "Static source inspection finds syntactic call sites only; it does not prove that absent calls are impossible.",
            "Dynamic imports, reflection, native extensions, dependencies, deployment wrappers, and runtime monkey-patching can be outside the scan.",
            "A call-site API reference alone does not establish that transmission occurs; call paths and trust boundaries are reported separately.",
            "This scan does not inspect system firewall rules, routing tables, NIC mode, or physical topology.",
        ],
    }


def _get_revision() -> str | None:
    root = Path(__file__).resolve().parents[3]
    try:
        git_directory = (root / ".git").resolve()
        head = (git_directory / "HEAD").read_text(encoding="ascii").strip()
        if head.startswith("ref: "):
            ref_path = (git_directory / head[5:]).resolve()
            if not ref_path.is_relative_to(git_directory):
                return None
            value = ref_path.read_text(encoding="ascii").strip()
            return value[:40] if re.fullmatch(r"[0-9a-fA-F]{40,64}", value) else None
        return head[:40] if re.fullmatch(r"[0-9a-fA-F]{40,64}", head) else None
    except (OSError, UnicodeError):
        return None


def _deployment_listener_snapshot() -> dict[str, Any]:
    """Read checked-in listener declarations without reading environment files."""
    root = Path(__file__).resolve().parents[3]
    compose_path = root / "docker-compose.yml"
    published: list[dict[str, str]] = []
    service: str | None = None
    in_services = False
    in_ports = False
    try:
        for line_number, line in enumerate(compose_path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.strip() == "services:":
                in_services, service, in_ports = True, None, False
                continue
            if not in_services:
                continue
            service_match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
            if service_match:
                service, in_ports = service_match.group(1), False
                continue
            if service and re.match(r"^    ports:\s*$", line):
                in_ports = True
                continue
            if service and in_ports:
                port_match = re.match(r"^\s{6}-\s*['\"]?([^'\"]+)['\"]?\s*$", line)
                if port_match:
                    raw = port_match.group(1).split("/", 1)[0].strip()
                    parts = raw.split(":")
                    if len(parts) == 2:
                        bind_address, published_port, container_port = "UNSPECIFIED", parts[0], parts[1]
                    elif len(parts) == 3:
                        bind_address, published_port, container_port = parts
                    else:
                        continue
                    published.append({
                        "service": service, "bind_address": bind_address,
                        "published_port": published_port, "container_port": container_port,
                        "source_reference": f"docker-compose.yml:{line_number}",
                    })
                elif line.strip() and not line.startswith("      "):
                    in_ports = False
    except (OSError, UnicodeError):
        return {"status": "UNAVAILABLE", "published_ports": [], "bind_hosts": [], "source_references": []}

    bind_hosts: list[dict[str, str]] = []
    for rel in ("backend/Dockerfile", "backend/scripts/run_dev.ps1"):
        path = root / rel
        try:
            for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                match = re.search(r"--host\s+([^\s\"']+)", line)
                if match:
                    bind_hosts.append({"host": match.group(1), "source_reference": f"{rel}:{line_number}"})
        except (OSError, UnicodeError):
            continue
    return {
        "status": "CONFIGURED" if published or bind_hosts else "UNAVAILABLE",
        "published_ports": published,
        "bind_hosts": bind_hosts,
        "source_references": ["docker-compose.yml", "backend/Dockerfile", "backend/scripts/run_dev.ps1"],
        "actual_reachability": "NOT_TESTED",
        "firewall_state": "NOT_INSPECTED",
    }


def _capture_worker_snapshot(manager: Any) -> dict[str, Any]:
    required_workers = (
        "capture_provider_thread",
        "packet_processor_thread",
        "capture_publisher_task",
    )
    try:
        counts = manager.active_worker_counts()
        if not isinstance(counts, dict):
            raise TypeError("capture worker counts are not a mapping")
        normalized = {name: counts.get(name) for name in required_workers}
        complete = all(type(value) is int and value >= 0 for value in normalized.values())
        return {
            "counts": normalized,
            "active_worker_count": sum(normalized.values()) if complete else None,
            "snapshot_complete": complete,
        }
    except Exception:
        return {
            "counts": {name: None for name in required_workers},
            "active_worker_count": None,
            "snapshot_complete": False,
        }


def _engine_worker_status(module: Any, symbol: str, worker_attribute: str = "_worker_task") -> dict[str, Any]:
    try:
        worker = getattr(getattr(module, symbol), worker_attribute)
        active = bool(worker and not worker.done())
        return {"state": "ACTIVE" if active else "INACTIVE", "active_worker_count": int(active)}
    except Exception:
        return {"state": "UNAVAILABLE", "active_worker_count": None}


def _runtime_snapshot(db: Session) -> dict[str, Any]:
    from app.services.realtime.manager import live_capture
    from app.services.unidirectional import ingestion
    from app.services.unidirectional.replay import pcap_replay
    from app.services.unidirectional.engine import traffic_engine
    from app.services.unidirectional import (
        ai_ml_engine, botnet_detection, ddos_detection, dns_detection,
        encrypted_traffic, exfiltration_detection, recon_detection,
    )
    from app.services.unidirectional.protected_networks import get_protected_network_configuration

    capture_workers = _capture_worker_snapshot(live_capture)

    try:
        provider = live_capture.interfaces()
        provider_snapshot = {
            "provider_name": provider.get("name") or provider.get("provider"),
            "provider_version": provider.get("version"),
            "available": provider.get("available"),
            "permission_status": provider.get("permission_status", live_capture.permission_status),
            "allowlist_configured": bool(provider.get("allowlist_configured")),
            "approved_interfaces": list(provider.get("approved_interfaces") or []),
            "detected_interface_count": provider.get("detected_interface_count"),
            "configuration_reason": provider.get("configuration_reason"),
            "provider_reason": _safe_provider_reason(provider.get("reason")),
            "npcap_admin_only": provider.get("npcap_admin_only"),
            "host_security_note": provider.get("host_security_note"),
            "permission_interface": provider.get("permission_interface"),
            "capture_status": live_capture.status,
            "last_received_packet_timestamp": live_capture.last_received_packet_timestamp,
            "capture_error": _capture_error_summary(live_capture.error),
        }
    except Exception as exc:
        provider_snapshot = {"available": None, "error": f"{type(exc).__name__}: capture provider status failed"}

    protected = get_protected_network_configuration()
    networks = list(protected.networks) if protected.valid else []
    counts = {"ipv4": sum(network.version == 4 for network in networks),
              "ipv6": sum(network.version == 6 for network in networks)}
    configured_integrations = {
        "virustotal": bool(settings.virustotal_api_key),
        "threatfox": bool(settings.threatfox_api_key),
        "abuseipdb": bool(settings.abuseipdb_api_key),
        "shodan": bool(settings.shodan_api_key),
        "ollama_base_url": bool(getattr(settings, "ollama_base_url", None)),
    }
    try:
        db.execute(text("SELECT 1"))
        database = {"status": "AVAILABLE", "backend": db.get_bind().dialect.name}
    except Exception:
        database = {"status": "UNAVAILABLE", "backend": db.get_bind().dialect.name}

    replay_task = getattr(pcap_replay, "task", None)
    replay_active = bool(replay_task and not replay_task.done()) if replay_task is not None else False
    replay_state = getattr(pcap_replay, "_state", None)

    feature_workers = {
        "feature3_ddos": _engine_worker_status(ddos_detection, "ddos_detection_engine"),
        "feature4_recon": _engine_worker_status(recon_detection, "recon_detection_engine"),
        "feature5_botnet": _engine_worker_status(botnet_detection, "botnet_detection_engine"),
        "feature6_dns": _engine_worker_status(dns_detection, "dns_detection_engine"),
        "feature7_encrypted": _engine_worker_status(encrypted_traffic, "encrypted_traffic_engine", "_task"),
        "feature8_exfiltration": _engine_worker_status(exfiltration_detection, "exfiltration_detection_engine", "_task"),
        "feature9_ai_ml": _engine_worker_status(ai_ml_engine, "hybrid_ai_ml_engine"),
    }
    active_workers = sum(
        int(item["active_worker_count"] or 0) for item in feature_workers.values()
        if isinstance(item.get("active_worker_count"), int)
    )
    if isinstance(capture_workers["active_worker_count"], int):
        active_workers += capture_workers["active_worker_count"]
    flow_tasks = [task for task in getattr(traffic_engine, "worker_tasks", []) if not task.done()]
    active_workers += len(flow_tasks)
    active_workers += int(bool(ingestion.processing_active()))
    active_workers += int(bool(replay_active))
    worker_snapshot_complete = (
        capture_workers["snapshot_complete"]
        and all(item.get("active_worker_count") is not None for item in feature_workers.values())
    )
    return {
        "captured_at": _now().isoformat() + "Z",
        "database": database,
        "capture_provider": provider_snapshot,
        "protected_network_configuration": {
            "state": "CONFIGURED" if protected.valid and protected.configured_cidrs else "UNCONFIGURED" if protected.valid else "INVALID",
            "valid": protected.valid,
            "source": protected.source,
            "network_count": len(networks),
            "ipv4_network_count": counts["ipv4"],
            "ipv6_network_count": counts["ipv6"],
            "validation_error_count": len(protected.errors),
            "errors": ["One or more protected-network CIDR entries failed validation."] if protected.errors else [],
            "cidr_values_redacted": True,
        },
        "external_integrations": configured_integrations,
        "management_listeners": _deployment_listener_snapshot(),
        "capture": {
            "status": live_capture.status,
            "session_active": live_capture.capture_session_id is not None,
            "active": live_capture.status in {"STARTING", "WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"},
            "last_received_packet_timestamp": live_capture.last_received_packet_timestamp,
            "capture_error": _capture_error_summary(live_capture.error),
            "worker_counts": capture_workers["counts"],
            "active_worker_count": capture_workers["active_worker_count"],
        },
        "ingestion": {"active": bool(ingestion.processing_active())},
        "replay": {"active": replay_active, "state": replay_state},
        "detection_workers": feature_workers,
        "flow_pipeline_active_workers": len(flow_tasks),
        "active_worker_count": active_workers if worker_snapshot_complete else None,
        "worker_snapshot_complete": worker_snapshot_complete,
    }


def _path_findings(scan: dict[str, Any], relative_files: list[str]) -> list[dict[str, Any]]:
    prefixes = tuple(path.replace("\\", "/") for path in relative_files)
    return [item for item in scan["findings"] if any(item["source_reference"].startswith(prefix + ":") for prefix in prefixes)]


def _check(check_id: str, category: str, component: str, description: str, method: str,
           result: str, evidence: list[Any], limitations: list[str] | None = None) -> dict[str, Any]:
    return {
        "check_id": check_id,
        "category": category,
        "component": component,
        "description": description,
        "executed_at": _now().isoformat() + "Z",
        "verification_method": method,
        "result": result,
        "evidence_references": evidence,
        "source_or_configuration_references": evidence,
        "observed_findings": [],
        "known_limitations": limitations or [],
        "reviewer": None,
    }


def _assessment(checks: list[dict[str, Any]], hardware_status: str) -> str:
    required = [item for item in checks if item.get("required_for_software_assessment", True)]
    results = {item["result"] for item in required}
    if "FAIL" in results:
        return "SOFTWARE_SAFETY_FAILURE"
    if "INCONCLUSIVE" in results:
        return "INSUFFICIENT_EVIDENCE"
    if "NOT_TESTED" in results:
        return "PARTIALLY_VERIFIED"
    if hardware_status in {"FAILED", "INCONCLUSIVE"}:
        return "INSUFFICIENT_EVIDENCE"
    if hardware_status != "VERIFIED_BY_AUTHORIZED_REVIEW":
        return "HARDWARE_VERIFICATION_PENDING"
    return "SOFTWARE_CHECKS_PASSED"


def _hardware_status(db: Session) -> dict[str, Any]:
    evidence = db.query(SafetyHardwareEvidence).order_by(SafetyHardwareEvidence.created_at.desc(), SafetyHardwareEvidence.evidence_id.desc()).first()
    if evidence is None:
        return {"status": "NOT_VERIFIED", "evidence_id": None, "submitted_at": None, "reviewed_at": None,
                "reviewer": None, "reason": "No hardware evidence has been submitted or independently reviewed."}
    review = db.query(SafetyHardwareReview).filter(SafetyHardwareReview.evidence_id == evidence.evidence_id).order_by(
        SafetyHardwareReview.created_at.desc(), SafetyHardwareReview.review_id.desc()).first()
    status = review.status if review else "EVIDENCE_SUBMITTED"
    return {
        "status": status,
        "evidence_id": evidence.evidence_id,
        "submitted_at": evidence.created_at.isoformat() + "Z" if evidence.created_at else None,
        "reviewed_at": review.created_at.isoformat() + "Z" if review else None,
        "reviewer": review.reviewer if review else None,
        "reason": review.reason if review else "Evidence is recorded but has not been reviewed by a different authorized administrator.",
        "operator_attestation": evidence.operator_attestation,
        "physical_inspection_status": evidence.physical_inspection_status,
        "independent_validation_status": evidence.independent_validation_status,
        "evidence_reference_count": len(evidence.evidence_references or []),
    }


def _redacted_hardware(status: dict[str, Any], is_admin: bool) -> dict[str, Any]:
    if is_admin:
        return status
    return {key: status.get(key) for key in (
        "status", "evidence_id", "submitted_at", "reviewed_at", "reason",
        "operator_attestation", "physical_inspection_status", "independent_validation_status",
        "evidence_reference_count",
    )}


def build_verification_report(db: Session, reason: str, requester: User) -> dict[str, Any]:
    """Build one evidence snapshot without starting a worker or making network calls."""
    source_root = Path(__file__).resolve().parents[1]
    scan = scan_source_tree(source_root)
    runtime = _runtime_snapshot(db)
    checks: list[dict[str, Any]] = []
    scanner_result = "INCONCLUSIVE" if scan["parse_errors"] else "PASS"
    packet_findings = [item for item in scan["findings"] if item["category"] in {
        "PACKET_TRANSMISSION_CAPABILITY", "SOCKET_OUTPUT_CAPABILITY",
    }]
    active_connection_findings = [item for item in scan["findings"] if item["category"] in {
        "ACTIVE_CONNECTION_CAPABILITY", "DNS_LOOKUP_CAPABILITY", "HTTP_REQUEST", "HTTP_CLIENT_CAPABILITY",
    }]
    checks.append(_check(
        "SOURCE.STATIC_SCAN", "STATIC_SOURCE_INSPECTION", "backend/app",
        "Parse and inspect application source for configured network, packet transmission and process-launch APIs.",
        scan["method"], scanner_result,
        [*scan["parse_errors"], *[item["source_reference"] for item in scan["findings"]]], scan["limitations"],
    ))
    packet_result = "FAIL" if packet_findings else ("INCONCLUSIVE" if scan["parse_errors"] else "PASS")
    checks.append(_check(
        "SOURCE.PACKET_TRANSMISSION", "PACKET_TRANSMISSION_AUDIT", "Features 1–12",
        "Find direct packet-send, injection, or socket output call sites in application Python source.",
        "Deterministic Python AST call-site scan; no matching APIs are executed.", packet_result,
        packet_findings or ["No direct packet-send or socket-output call sites found in scanned backend/app Python source."],
        ["A clean static scan is not proof against native extensions, dynamic calls, dependencies, or host-level packet transmission."],
    ))
    checks[-1]["observed_findings"] = packet_findings
    connection_result = "INCONCLUSIVE" if active_connection_findings or scan["parse_errors"] else "PASS"
    checks.append(_check(
        "SOURCE.ACTIVE_CONNECTIONS", "OUTBOUND_COMMUNICATION_AUDIT", "Application network-capable call sites",
        "Classify active HTTP/socket/DNS call sites by reachability and plane; do not treat their existence as proof of transmission.",
        "AST call-site scan plus reviewed source call-path classification; no API is invoked.", connection_result,
        active_connection_findings or ["No active connection API call sites found in scanned backend/app Python source."],
        ["The ThreatIntelligence service is reachable from legacy intelligence, dashboard and threat-hunter paths and may disclose observed indicators to configured providers.",
         "The separate SIH Feature 10 correlation service uses local imported IOC records; it does not require a third-party lookup.",
         "The optional Ollama helper has no in-repository call site located; destination safety remains unclassified."],
    ))
    checks[-1]["observed_findings"] = active_connection_findings

    component_matrix = []
    for component in COMPONENTS:
        component_findings = _path_findings(scan, component["files"])
        active_in_data_plane = [item for item in component_findings if item["category"] in {
            "PACKET_TRANSMISSION_CAPABILITY", "SOCKET_OUTPUT_CAPABILITY", "ACTIVE_CONNECTION_CAPABILITY",
        }]
        result = "FAIL" if active_in_data_plane else ("INCONCLUSIVE" if scan["parse_errors"] else "PASS")
        check_id = f"SOURCE.{component['id']}"
        check = _check(
            check_id, "COMPONENT_STATIC_REVIEW", component["id"],
            f"Inspect reviewed component files for direct packet transmission and active connection APIs: {component['name']}.",
            "Deterministic AST source inspection of the listed files; no application functions are executed.", result,
            [*component["files"], *[item["source_reference"] for item in component_findings]],
            [component["boundary"], "Static source inspection is not a controlled execution test and cannot prove hardware or dependency behavior."],
        )
        check["observed_findings"] = component_findings
        checks.append(check)
        component_matrix.append({**component, "static_result": result, "check_id": check_id,
                                 "findings": component_findings})
        checks.append(_check(
            f"DYNAMIC.{component['id']}", "CONTROLLED_EXECUTION", component["id"],
            f"Run this component with network transmission APIs intercepted before use: {component['name']}.",
            "No controlled execution harness is invoked by this static verification run.", "NOT_TESTED",
            ["No runtime network API was invoked by this verification run."],
            ["Run isolated interception tests for this component before claiming runtime non-transmission."],
        ))

    capture = runtime["capture_provider"]
    allowlist_result = (
        "PASS" if capture.get("allowlist_configured") and capture.get("approved_interfaces")
        else "INCONCLUSIVE" if capture.get("allowlist_configured") is True or capture.get("allowlist_configured") is None
        else "NOT_TESTED"
    )
    checks.append(_check(
        "CONFIG.CAPTURE_PROVIDER", "CONFIGURATION_VERIFICATION", "Passive capture provider",
        "Read provider name, version, and availability without initializing capture.",
        "Existing capture-provider status check; no interface is opened.",
        "PASS" if capture.get("available") is True else "INCONCLUSIVE" if capture.get("available") is False else "NOT_TESTED",
        [{key: capture.get(key) for key in ("provider_name", "provider_version", "available", "provider_reason", "npcap_admin_only", "host_security_note", "capture_error")}],
        ["Provider availability does not prove that a live interface can supply packets or is physically receive-only."],
    ))
    checks.append(_check(
        "CONFIG.CAPTURE_ALLOWLIST", "CONFIGURATION_VERIFICATION", "Passive capture provider",
        "Read the configured allow-list and provider availability without starting capture or enumerating traffic.",
        "Existing LiveCaptureManager.interfaces() configuration/provider status; no interface is opened.", allowlist_result,
        [{key: capture.get(key) for key in ("provider_name", "provider_version", "available", "permission_status", "permission_interface", "npcap_admin_only", "host_security_note", "allowlist_configured", "approved_interfaces", "detected_interface_count", "configuration_reason")}],
        ["An approved interface list does not prove the adapter or physical link is receive-only."],
    ))
    permission = capture.get("permission_status")
    checks.append(_check(
        "CONFIG.CAPTURE_PERMISSIONS", "CONFIGURATION_VERIFICATION", "Passive capture permissions",
        "Report the last provider/interface access result without requesting elevation.",
        "Read the last explicit non-promiscuous open-and-close preflight or successful capture result; this safety check does not open an interface.",
        "PASS" if permission == "CAPTURE_ACCESS_VERIFIED" else "INCONCLUSIVE" if permission == "CAPTURE_ACCESS_DENIED" else "NOT_TESTED",
        [{"permission_status": permission, "interface": capture.get("permission_interface")}],
        ["Access verification applies only to the specific interface and time of the last successful open-and-close check; it does not establish receive-only hardware."],
    ))
    protected = runtime["protected_network_configuration"]
    protected_result = "PASS" if protected["state"] == "CONFIGURED" and protected["valid"] else (
        "FAIL" if not protected["valid"] else "NOT_TESTED"
    )
    checks.append(_check(
        "CONFIG.PROTECTED_NETWORKS", "CONFIGURATION_VERIFICATION", "Protected network direction classification",
        "Read validity and address-family counts without persisting or disclosing CIDR values.",
        "Existing protected-network configuration parser; no traffic is classified or generated.", protected_result,
        [{key: protected.get(key) for key in ("state", "valid", "source", "network_count", "ipv4_network_count", "ipv6_network_count", "errors", "cidr_values_redacted")}],
        ["CIDR configuration supports direction classification; it is not evidence of physical unidirectionality."],
    ))
    external = runtime["external_integrations"]
    configured_external = any(external.get(key) for key in ("virustotal", "threatfox", "abuseipdb", "shodan"))
    external_result = "INCONCLUSIVE" if configured_external else "PASS"
    checks.append(_check(
        "CONFIG.EXTERNAL_INTEGRATIONS", "CONFIGURATION_VERIFICATION", "Optional outbound integrations",
        "Record only whether provider settings exist; never expose keys or endpoint values.",
        "Boolean configuration-presence inspection; no provider request or DNS lookup is performed.", external_result,
        [{"provider_configured": {key: bool(value) for key, value in external.items()},
          "destination_values_redacted": True}],
        ["If enabled, legacy reputation calls may send observed IP/domain indicators to external services; administrator approval alone does not establish a safe trust boundary.",
         "Ollama helper is optional and its in-repository call reachability is unestablished."],
    ))
    listeners = runtime["management_listeners"]
    checks.append(_check(
        "CONFIG.MANAGEMENT_LISTENERS", "MANAGEMENT_PLANE_BOUNDARY", "HTTP, database and frontend listeners",
        "Read checked-in Compose and launcher bind/port declarations; do not connect, scan, or inspect firewall state.",
        "Local deployment-file inspection only; actual host reachability was not probed.",
        "INCONCLUSIVE" if listeners.get("published_ports") or listeners.get("bind_hosts") else "NOT_TESTED",
        [listeners],
        ["The checked-in Compose file publishes management/application ports and the backend binds 0.0.0.0; external reachability depends on deployment host, routing and firewall configuration, none of which was tested."],
    ))
    workers_result = "PASS" if runtime["worker_snapshot_complete"] and runtime["active_worker_count"] == 0 else "INCONCLUSIVE"
    checks.append(_check(
        "RUNTIME.WORKERS", "RUNTIME_CONFIGURATION", "Capture, ingestion, replay and detection workers",
        "Read currently exposed worker counters and capture/replay states; do not start or stop workers.",
        "Read-only snapshots from existing service status methods.", workers_result,
        [{key: runtime.get(key) for key in ("capture", "ingestion", "replay", "detection_workers", "flow_pipeline_active_workers", "active_worker_count", "worker_snapshot_complete")}],
        ["Snapshot records current in-memory service state only; it is not a history of prior worker activity."],
    ))
    replay_state = runtime["replay"]
    replay_result = "PASS" if replay_state["active"] is False else "INCONCLUSIVE"
    checks.append(_check(
        "RUNTIME.REPLAY_INGESTION", "REPLAY_AND_INGESTION_SAFETY", "Feature 1 and offline replay",
        "Check current capture/replay ingestion state and statically-reviewed offline reader paths; do not replay a capture.",
        "Read-only ingestion/replay state plus component source scan.", replay_result,
        ["backend/app/services/unidirectional/ingestion.py", "backend/app/services/unidirectional/replay.py", "backend/app/services/unidirectional/pcap.py", replay_state],
        ["Offline reader call paths are reviewed; controlled mocked interception of a complete PCAP/PCAPNG run remains NOT_TESTED."],
    ))
    checks.append(_check(
        "HARDWARE.DATA_DIODE", "HARDWARE_DATA_DIODE", "Physical one-way isolation",
        "Report reviewed hardware evidence state separately from software findings.",
        "Persisted administrator evidence/review records; this software run performs no physical inspection.",
        "NOT_TESTED", ["Physical isolation is not verified by application source inspection."],
        [DISCLAIMER],
    ))
    checks[-1]["required_for_software_assessment"] = False

    hardware = _hardware_status(db)
    assessment = _assessment(checks, hardware["status"])
    revision = _get_revision()
    return {
        "project": "SentinelAI OS — SIH26145 Feature 13 One-Way Safety Verification",
        "run_id": str(uuid.uuid4()),
        "created_at": _now().isoformat() + "Z",
        "requested_by": requester.email,
        "request_reason": reason,
        "application_revision": revision,
        "software_assessment": assessment,
        "hardware_assessment": hardware,
        "hardware_status": hardware["status"],
        "summary": {
            "total_checks": len(checks),
            "passed_checks": sum(item["result"] == "PASS" for item in checks),
            "failed_checks": sum(item["result"] == "FAIL" for item in checks),
            "untested_checks": sum(item["result"] == "NOT_TESTED" for item in checks),
            "inconclusive_checks": sum(item["result"] == "INCONCLUSIVE" for item in checks),
            "unclassified_components": sum(item["classification"] == "UNCLASSIFIED" for item in TRUST_BOUNDARIES),
            "component_count": len(component_matrix),
        },
        "checks": checks,
        "component_matrix": component_matrix,
        "trust_boundaries": list(TRUST_BOUNDARIES),
        "runtime_configuration": runtime,
        "source_scan": scan,
        "report_limitations": [
            "No network call, DNS resolution, packet transmission, packet injection, active scan, capture start, or replay was performed by this verification run.",
            "Feature-specific controlled execution checks are explicitly NOT_TESTED; static review is not a substitute.",
            "The management listener's actual bind/exposure and system firewall/routing/NIC settings were not established by this application-level snapshot.",
            "Hardware evidence has not been physically inspected by this software. Hardware status is independent of the software assessment.",
            DISCLAIMER,
        ],
        "required_disclaimer": DISCLAIMER,
    }


def canonical_digest(report: dict[str, Any]) -> str:
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def audit_event(db: Session, actor: User, action: str, target_id: str | None, details: dict[str, Any]) -> None:
    db.add(SafetyAuditEvent(
        event_id=str(uuid.uuid4()), actor_id=actor.id, actor=actor.email,
        action=action, target_id=target_id, details=details, created_at=_now(),
    ))


def public_run(row: SafetyVerificationRun, is_admin: bool) -> dict[str, Any]:
    report = copy.deepcopy(row.report or {})
    stored_digest_matches = canonical_digest(report) == row.report_digest
    report["integrity"] = {
        "stored_digest_matches": stored_digest_matches,
        "digest_algorithm": "SHA-256 over canonical JSON; integrity check only, not a cryptographic chain of custody.",
    }
    report["finalization"] = {
        "finalized": row.finalized_at is not None,
        "finalized_by": row.finalized_by,
        "finalized_at": row.finalized_at.isoformat() + "Z" if row.finalized_at else None,
        "reason": row.finalization_reason,
        "finalized_digest_matches": row.finalized_at is None or (stored_digest_matches and row.finalized_digest == row.report_digest),
    }
    if not is_admin:
        report["requested_by"] = None
        runtime = report.get("runtime_configuration") or {}
        runtime["capture_provider"] = {key: runtime.get("capture_provider", {}).get(key) for key in (
            "provider_name", "provider_reason", "configuration_reason", "available", "permission_status", "allowlist_configured", "approved_interfaces", "capture_status",
        )}
        report["runtime_configuration"] = runtime
        report["hardware_assessment"] = _redacted_hardware(report.get("hardware_assessment") or {}, False)
        report["source_scan"] = {key: value for key, value in (report.get("source_scan") or {}).items() if key != "source_root"}
    return report


def current_overview(db: Session, is_admin: bool) -> dict[str, Any]:
    row = db.query(SafetyVerificationRun).order_by(SafetyVerificationRun.created_at.desc(), SafetyVerificationRun.run_id.desc()).first()
    hardware = _hardware_status(db)
    latest = public_run(row, is_admin) if row else None
    current = _runtime_snapshot(db)
    return {
        "verification_state": "VERIFICATION_NOT_RUN" if row is None else "AVAILABLE",
        "software_assessment": latest.get("software_assessment") if latest else "NOT_TESTED",
        "latest_run": latest,
        "current_configuration": current if is_admin else {
            "captured_at": current["captured_at"], "database": current["database"],
            "capture_provider": {key: current["capture_provider"].get(key) for key in (
                "provider_name", "provider_reason", "configuration_reason", "available", "permission_status", "allowlist_configured", "approved_interfaces", "capture_status",
            )},
            "protected_network_configuration": {key: value for key, value in current["protected_network_configuration"].items() if key not in {"source", "errors"}},
            "external_integrations": {key: bool(value) for key, value in current["external_integrations"].items()},
            "management_listeners": current["management_listeners"],
            "capture": {"status": current["capture"]["status"], "active": current["capture"]["active"], "last_received_packet_timestamp": current["capture"]["last_received_packet_timestamp"]},
            "ingestion": current["ingestion"], "replay": {"active": current["replay"]["active"]},
            "active_worker_count": current["active_worker_count"],
        },
        "hardware_assessment": _redacted_hardware(hardware, is_admin),
        "boundaries": list(TRUST_BOUNDARIES),
        "project": "SentinelAI OS — SIH26145 Feature 13 One-Way Safety Verification",
        "required_disclaimer": DISCLAIMER,
    }


def verify_hardware_review_request(evidence: SafetyHardwareEvidence, reviewer: User, status: str) -> None:
    if status != "VERIFIED_BY_AUTHORIZED_REVIEW":
        return
    missing = []
    for key in ("manufacturer", "model", "device_identifier", "sender_topology", "receiver_topology",
                "approved_connection_path", "vendor_documentation_reference", "authorized_verifier", "verification_date"):
        if not getattr(evidence, key):
            missing.append(key)
    if not evidence.evidence_references:
        missing.append("evidence_references")
    if evidence.physical_inspection_status != "PASS":
        missing.append("physical_inspection_status must be PASS")
    if evidence.independent_validation_status != "PASS":
        missing.append("independent_validation_status must be PASS")
    if not evidence.operator_attestation:
        missing.append("operator_attestation")
    if evidence.submitted_by_id == reviewer.id:
        missing.append("review must be performed by a different administrator than the submitter")
    if missing:
        raise ValueError("Cannot verify hardware evidence; incomplete or unverified items: " + ", ".join(missing))


def hardware_evidence_public(evidence: SafetyHardwareEvidence, latest_review: SafetyHardwareReview | None,
                             is_admin: bool) -> dict[str, Any]:
    status = latest_review.status if latest_review else "EVIDENCE_SUBMITTED"
    result: dict[str, Any] = {
        "evidence_id": evidence.evidence_id,
        "status": status,
        "submitted_at": evidence.created_at.isoformat() + "Z" if evidence.created_at else None,
        "reviewed_at": latest_review.created_at.isoformat() + "Z" if latest_review else None,
        "reviewer": latest_review.reviewer if latest_review else None,
        "review_reason": latest_review.reason if latest_review else None,
        "operator_attestation": evidence.operator_attestation,
        "physical_inspection_status": evidence.physical_inspection_status,
        "independent_validation_status": evidence.independent_validation_status,
        "evidence_reference_count": len(evidence.evidence_references or []),
    }
    if is_admin:
        result.update({
            "submitted_by": evidence.submitted_by,
            "manufacturer": evidence.manufacturer,
            "model": evidence.model,
            "device_identifier": evidence.device_identifier,
            "sender_topology": evidence.sender_topology,
            "receiver_topology": evidence.receiver_topology,
            "approved_connection_path": evidence.approved_connection_path,
            "vendor_documentation_reference": evidence.vendor_documentation_reference,
            "authorized_verifier": evidence.authorized_verifier,
            "verification_date": evidence.verification_date.isoformat() + "Z" if evidence.verification_date else None,
            "evidence_references": list(evidence.evidence_references or []),
            "outstanding_risks": evidence.outstanding_risks,
        })
    return result
