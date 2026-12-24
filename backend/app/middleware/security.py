from __future__ import annotations

import ipaddress
import threading
import time
from collections import OrderedDict, deque
from functools import lru_cache
from ipaddress import IPv4Address, IPv6Address, IPv4Network, IPv6Network
from urllib.parse import urlsplit

import logging
from fastapi import Request, status
from fastapi.responses import JSONResponse
from jose import JWTError, jwt
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware
from sqlalchemy.engine import make_url

from app.core.config import Settings, settings
from app.db.session import SessionLocal
from app.models.audit_log import AuditLog
from app.models.user import User
from app.services.websocket_manager import ws_manager

logger = logging.getLogger(__name__)


def _is_administrator_activity(path: str, method: str) -> bool:
    path = path.lower()
    method = method.upper()
    if path.startswith("/api/v1/admin/") or path.endswith("/configuration"):
        return True
    if any(marker in path for marker in (
        "/live/interfaces/approval", "/live/start", "/live/stop", "/realtime/start", "/realtime/pause", "/realtime/stop",
        "/security-center/mode", "/security-center/lockdown/", "/terminal/exec", "/attack-simulator/", "/simulate-attack",
        "/enforcement/local-firewall/",
        "/unidirectional/demo/", "/unidirectional/benchmark", "/ai-ml/training", "/ai-ml/datasets/labels",
        "/ai-ml/models/", "/threat-intelligence/imports", "/threat-intelligence/feeds/", "/threat-intelligence/correlations/run",
        "/threat-intelligence/correlations/jobs/", "/threat-intelligence/retention/", "/incidents/correlation",
        "/incidents/analysts", "/incidents/assignment", "/incidents/audit", "/performance/benchmarks/compare",
        "/performance/benchmarks/", "/safety/verify", "/safety/hardware/evidence",
    )):
        return True
    if path.endswith("/performance/benchmarks") and method in {"POST", "PUT", "DELETE"}:
        return True
    if path.endswith("/safety/runs/finalize") or ("/safety/runs/" in path and path.endswith("/finalize")):
        return True
    return False


def parse_trusted_proxy_networks(value: str) -> tuple[IPv4Network | IPv6Network, ...]:
    """Parse explicitly configured trusted proxy addresses/CIDRs."""
    entries = [item.strip() for item in value.split(",") if item.strip()]
    if len(entries) > 256:
        raise RuntimeError("TRUSTED_PROXY_IPS accepts at most 256 IP addresses or CIDRs.")
    networks = []
    for item in entries:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise RuntimeError(
                "TRUSTED_PROXY_IPS must be a comma-separated list of valid IP addresses or CIDRs."
            ) from exc
    return tuple(networks)


def parse_trusted_hosts(value: str) -> tuple[str, ...]:
    """Parse explicit HTTP Host allowlist entries; wildcard is subdomain-only."""
    entries = [item.strip().lower() for item in value.split(",") if item.strip()]
    if len(entries) > 128:
        raise RuntimeError("TRUSTED_HOSTS accepts at most 128 host names.")
    normalized: list[str] = []
    for entry in entries:
        candidate = entry[2:] if entry.startswith("*.") else entry
        try:
            parsed = urlsplit("//" + candidate)
            hostname = parsed.hostname
            has_port = parsed.port is not None
        except ValueError as exc:
            raise RuntimeError("TRUSTED_HOSTS must contain valid host names without ports or paths.") from exc
        if (not hostname or has_port or parsed.path or parsed.username or parsed.password
                or "*" in candidate or candidate in {".", ".."}):
            raise RuntimeError("TRUSTED_HOSTS must contain valid host names without ports or paths.")
        if entry.startswith("*.") and "." not in hostname:
            raise RuntimeError("TRUSTED_HOSTS wildcards must name a specific parent domain.")
        normalized.append(entry)
    return tuple(dict.fromkeys(normalized))


def validate_rate_limit_configuration(config: Settings = settings) -> None:
    if config.rate_limit_requests < 1 or config.rate_limit_window_seconds < 1:
        raise RuntimeError("Rate-limit request count and window must be positive integers.")
    if not 1 <= config.rate_limit_max_entries <= 1_000_000:
        raise RuntimeError("RATE_LIMIT_MAX_ENTRIES must be between 1 and 1000000.")
    parse_trusted_proxy_networks(config.trusted_proxy_ips)


def _validated_origin(value: str, *, setting_name: str, allowed_schemes: set[str]) -> str:
    try:
        parsed = urlsplit(value.strip())
        _ = parsed.port
    except ValueError as exc:
        raise RuntimeError(f"{setting_name} must be a valid origin URL.") from exc
    if (
        parsed.scheme.lower() not in allowed_schemes
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or any(char in value for char in " \t\r\n;'")
    ):
        raise RuntimeError(f"{setting_name} must contain only approved origin URLs without paths or credentials.")
    return f"{parsed.scheme.lower()}://{parsed.netloc}"


def parse_csp_extra_connect_sources(value: str, environment: str) -> tuple[str, ...]:
    entries = [item.strip() for item in value.split(",") if item.strip()]
    if len(entries) > 64:
        raise RuntimeError("CSP_EXTRA_CONNECT_SRC accepts at most 64 approved origins.")
    allowed_schemes = {"https", "wss"}
    if environment.strip().lower() not in {"production", "prod"}:
        allowed_schemes |= {"http", "ws"}
    sources = []
    for item in entries:
        origin = _validated_origin(
            item, setting_name="CSP_EXTRA_CONNECT_SRC", allowed_schemes=allowed_schemes,
        )
        if origin not in sources:
            sources.append(origin)
    return tuple(sources)


def build_content_security_policy(config: Settings = settings) -> str:
    environment = config.environment.strip().lower()
    allowed_schemes = {"https"} if environment in {"production", "prod"} else {"http", "https"}
    frontend = _validated_origin(
        config.frontend_origin, setting_name="FRONTEND_ORIGIN", allowed_schemes=allowed_schemes,
    )
    frontend_scheme, frontend_authority = frontend.split("://", 1)
    connect_sources = ["'self'", "https://cdn.jsdelivr.net"]
    if frontend_scheme == "https":
        connect_sources.append(f"wss://{frontend_authority}")
    elif environment not in {"production", "prod"}:
        connect_sources.append(f"ws://{frontend_authority}")
    connect_sources.extend(parse_csp_extra_connect_sources(config.csp_extra_connect_src, environment))
    connect_src = " ".join(dict.fromkeys(connect_sources))
    return "; ".join((
        "default-src 'self'",
        "base-uri 'self'",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' data: https://fonts.gstatic.com",
        "img-src 'self' data: blob:",
        f"connect-src {connect_src}",
        "media-src 'self' blob:",
        "worker-src 'self' blob:",
    ))


def validate_response_security_configuration(config: Settings = settings) -> None:
    build_content_security_policy(config)
    if config.environment.strip().lower() in {"production", "prod"}:
        trusted_hosts = parse_trusted_hosts(config.trusted_hosts)
        if not trusted_hosts:
            raise RuntimeError("Production startup requires an explicit TRUSTED_HOSTS allowlist.")
        frontend_host = urlsplit(config.frontend_origin).hostname
        if frontend_host and not any(
            allowed == frontend_host or (allowed.startswith("*.") and frontend_host.endswith(allowed[1:]))
            for allowed in trusted_hosts
        ):
            raise RuntimeError("FRONTEND_ORIGIN host must be included in TRUSTED_HOSTS.")

    bounds = (
        config.database_pool_size >= 1,
        config.database_max_overflow >= 0,
        config.database_pool_timeout_seconds >= 1,
        config.database_pool_recycle_seconds >= 0,
    )
    if not all(bounds):
        raise RuntimeError("Database pool settings must use positive bounded values.")


def validate_deployment_configuration(config: Settings = settings) -> None:
    """Reject incomplete production wiring without logging any configured values."""
    if config.environment.strip().lower() not in {"production", "prod"}:
        return
    try:
        database_url = make_url(config.database_url)
    except Exception as exc:
        raise RuntimeError("Production requires a valid database URL.") from exc
    if database_url.drivername not in {"postgresql+psycopg", "postgresql+psycopg2"}:
        raise RuntimeError("Production requires PostgreSQL with an installed supported driver.")
    if not database_url.host or not database_url.database or not database_url.username or not database_url.password:
        raise RuntimeError("Production database URL must contain host, database, user, and password components.")
    if config.max_pcap_size_bytes < 1 or config.pcap_capture_retention_count < 1:
        raise RuntimeError("Production capture size and retention limits must be positive.")


@lru_cache(maxsize=16)
def _trusted_proxy_networks(value: str) -> tuple[IPv4Network | IPv6Network, ...]:
    return parse_trusted_proxy_networks(value)


def is_trusted_proxy(address: IPv4Address | IPv6Address, networks: tuple[IPv4Network | IPv6Network, ...]) -> bool:
    return any(address.version == network.version and address in network for network in networks)


def resolve_client_ip(
    peer_ip: str | None,
    forwarded_for: str | None,
    trusted_networks: tuple[IPv4Network | IPv6Network, ...],
) -> str:
    """Use X-Forwarded-For only for a trusted immediate peer and valid bounded chains."""
    try:
        peer = ipaddress.ip_address(peer_ip or "")
    except ValueError:
        return "unknown"

    if not forwarded_for or not is_trusted_proxy(peer, trusted_networks):
        return peer.compressed
    if len(forwarded_for) > 2048:
        return peer.compressed

    raw_hops = [value.strip() for value in forwarded_for.split(",")]
    if not raw_hops or len(raw_hops) > 32:
        return peer.compressed
    try:
        hops = [ipaddress.ip_address(value) for value in raw_hops]
    except ValueError:
        return peer.compressed

    current = peer
    for hop in reversed(hops):
        if not is_trusted_proxy(current, trusted_networks):
            break
        current = hop
    return current.compressed


class BoundedRateLimiter:
    """Thread-safe fixed-window buckets with lazy expiry and a strict size cap."""

    _CLEANUP_BUDGET = 64

    def __init__(self) -> None:
        self._entries: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(
        self,
        client_ip: str,
        path: str,
        *,
        now: float,
        limit: int,
        window_seconds: int,
        max_entries: int,
    ) -> bool:
        cutoff = now - window_seconds
        key = (client_ip, path)
        with self._lock:
            # Entries are ordered by most recent access, so expired inactive
            # buckets can be removed from the front without a background task.
            for _ in range(min(len(self._entries), self._CLEANUP_BUDGET)):
                first_key = next(iter(self._entries))
                first_bucket = self._entries[first_key]
                if first_bucket and first_bucket[-1] > cutoff:
                    break
                self._entries.popitem(last=False)

            while len(self._entries) > max_entries:
                self._entries.popitem(last=False)

            bucket = self._entries.get(key)
            if bucket is not None:
                while bucket and bucket[0] <= cutoff:
                    bucket.popleft()
                if not bucket:
                    del self._entries[key]
                    bucket = None
                else:
                    self._entries.move_to_end(key)

            if bucket is None:
                while len(self._entries) >= max_entries:
                    self._entries.popitem(last=False)
                bucket = deque()
                self._entries[key] = bucket

            if len(bucket) >= limit:
                return False
            bucket.append(now)
            self._entries.move_to_end(key)
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


_request_windows = BoundedRateLimiter()


class SecurityMiddleware(BaseHTTPMiddleware):
    @staticmethod
    def _apply_security_headers(request: Request, response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), geolocation=(), microphone=(self)")
        response.headers.setdefault("Content-Security-Policy", build_content_security_policy())
        if settings.environment.strip().lower() in {"production", "prod"} and request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response

    async def dispatch(self, request: Request, call_next):
        is_api_request = request.url.path.startswith("/api/")
        is_public_health_request = request.url.path in {"/health", "/livez", "/readyz"}
        if (is_api_request or is_public_health_request) and request.method not in {"OPTIONS"}:
            client_ip = self._client_ip(request)
            if not _request_windows.allow(
                client_ip,
                request.url.path,
                now=time.monotonic(),
                limit=settings.rate_limit_requests,
                window_seconds=settings.rate_limit_window_seconds,
                max_entries=settings.rate_limit_max_entries,
            ):
                response = JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Rate limit exceeded"},
                )
                return self._apply_security_headers(request, response)

        response = await call_next(request)

        if is_api_request:
            await self._write_audit_log(request, response.status_code)

        return self._apply_security_headers(request, response)

    @staticmethod
    def _client_ip(request: Request) -> str:
        peer_ip = request.client.host if request.client else None
        networks = _trusted_proxy_networks(settings.trusted_proxy_ips)
        return resolve_client_ip(peer_ip, request.headers.get("x-forwarded-for"), networks)

    async def _write_audit_log(self, request: Request, status_code: int) -> None:
        client_ip = self._client_ip(request)
        user_id = None
        role = "anonymous"
        session: Session = SessionLocal()
        try:
            auth_header = request.headers.get("authorization", "")
            if auth_header.startswith("Bearer "):
                token = auth_header.split(" ", 1)[1].strip()
                try:
                    payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
                    token_user_id = int(payload.get("sub"))
                    account = session.query(User).filter(
                        User.id == token_user_id,
                        User.is_active.is_(True),
                    ).first()
                    if account:
                        user_id = account.id
                        # Claims can outlive a role change. Audit the database role used by RBAC.
                        role = account.role
                except (JWTError, ValueError, TypeError):
                    pass

            session.add(
                AuditLog(
                    user_id=user_id,
                    request_path=request.url.path,
                    request_method=request.method,
                    status_code=status_code,
                    ip_address=client_ip,
                    role=role,
                    action=f"{request.method} {request.url.path}",
                    event_metadata={"query": dict(request.query_params)},
                    detail="request processed",
                )
            )
            session.commit()
            try:
                message = {
                    "channel": "module_status_update",
                    "payload": {
                        "module": request.url.path,
                        "status_code": status_code,
                        "request_path": request.url.path,
                        "created_at": time.time(),
                    },
                }
                await ws_manager.broadcast_json_to_roles(
                    message,
                    {"admin"} if _is_administrator_activity(request.url.path, request.method) else {"admin", "analyst"},
                )
            except Exception as exc:
                logger.exception("Failed to broadcast websocket audit: %s", exc)
        except Exception as exc:
            logger.exception("Failed to write audit log: %s", exc)
            session.rollback()
        finally:
            session.close()
