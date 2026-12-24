import os
import tempfile
from pathlib import Path
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


_DEVELOPMENT_JWT_SECRET = "change-this-in-production"
_KNOWN_WEAK_JWT_SECRETS = {
    "change-this-in-production",
    "changeme",
    "change-me",
    "secret",
    "secret-key",
    "your-secret-key",
    "your-secret-key-here",
    "replace-me",
    "replace-this-secret",
    "development-secret",
    "test-secret",
}


def validate_jwt_secret(secret: str | None, environment: str) -> None:
    """Reject known or weak signing keys before production startup side effects."""
    if environment.strip().lower() not in {"production", "prod"}:
        return

    value = secret.strip() if isinstance(secret, str) else ""
    if (
        len(value) < 32
        or value.lower() in _KNOWN_WEAK_JWT_SECRETS
        or len(set(value)) < 12
    ):
        raise RuntimeError(
            "Production startup requires a strong JWT_SECRET (at least 32 characters, "
            "not a known placeholder). Configure a random secret such as one generated "
            "with Python secrets.token_urlsafe(48). The secret value is never logged."
        )


def _load_dotenv_file(path: Path) -> None:
    if not path.exists():
        return

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()

        if value and len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]

        if not os.environ.get(key):
            os.environ[key] = value


class Settings(BaseSettings):
    app_name: str = "SentinelAI OS"
    environment: str = "development"
    backend_host: str = "0.0.0.0"
    backend_port: int = 8000
    # Default to a local SQLite DB for easy local development; override with DATABASE_URL for production/docker
    database_url: str = "sqlite:///./dev.db"
    database_pool_size: int = 5
    database_max_overflow: int = 10
    database_pool_timeout_seconds: int = 30
    database_pool_recycle_seconds: int = 1800
    jwt_secret: str | None = None
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60 * 24
    frontend_origin: str = "http://localhost:5173"
    trusted_hosts: str = ""
    data_directory: str = str(Path(__file__).resolve().parents[2] / "data")
    report_directory: str = "generated_reports"
    pcap_upload_temp_dir: str = str(Path(tempfile.gettempdir()) / "sentinelai-pcap-uploads")

    chatgpt_api_key: str | None = None
    openai_api_key: str | None = None
    openai_model: str = "gpt-4o-mini"
    azure_openai_endpoint: str | None = None
    azure_openai_api_key: str | None = None
    azure_openai_deployment: str | None = None
    azure_openai_api_version: str = "2024-04-01-preview"
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-1.5-flash"
    ollama_base_url: str | None = None
    ollama_model: str = "llama3"
    virustotal_api_key: str | None = None
    threatfox_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    shodan_api_key: str | None = None
    # GeoIP data remains opt-in. Local MaxMind/GeoLite2 City is preferred; IPinfo
    # Core is used only when a server-side token is configured.
    geoip_city_database_path: str | None = None
    ipinfo_api_token: str | None = None
    geoip_cache_capacity: int = 10000
    geoip_cache_ttl_seconds: int = 604800
    geoip_negative_cache_ttl_seconds: int = 3600
    geoip_max_ips_per_response: int = 100
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60
    rate_limit_max_entries: int = 10000
    trusted_proxy_ips: str = ""
    csp_extra_connect_src: str = ""

    simulation_interval_seconds: int = 8
    # Maximum upload size for code scans (bytes). Set to null/None to disable limit.
    max_upload_size_bytes: int | None = 50 * 1024 * 1024  # 50 MB
    unidirectional_enabled: bool = True
    unidirectional_queue_size: int = 1000
    unidirectional_workers: int = 1
    unidirectional_benchmark_enabled: bool = True
    unidirectional_replay_speed: float = 1.0
    max_pcap_size_bytes: int = 250 * 1024 * 1024
    pcap_metadata_packet_limit: int = 100000
    pcap_capture_retention_count: int = 20
    pcap_feature_window_seconds: float = 60.0
    pcap_feature_flow_state_limit: int = 10000
    pcap_feature_window_packet_limit: int = 100000
    pcap_feature_record_limit: int = 100
    pcap_feature_publish_interval_packets: int = 1000
    unidirectional_allowed_interfaces: str = ""
    unidirectional_live_emit_interval_seconds: float = 1.0
    protected_network_cidrs: str | None = None
    # Deprecated environment variable retained for deployments that have not migrated.
    unidirectional_protected_cidrs: str = ""

    @model_validator(mode="after")
    def preserve_local_development_jwt_secret(self):
        # Keep existing development tokens and local startup behavior. Production
        # deliberately has no fallback and is validated before startup writes.
        if self.environment.strip().lower() not in {"production", "prod"} and not self.jwt_secret:
            self.jwt_secret = _DEVELOPMENT_JWT_SECRET
        return self

    # Resolve the backend/.env file relative to this config file so env vars are loaded
    # reliably even when the process CWD is elsewhere.
    _env_path = Path(__file__).resolve().parents[2] / ".env"
    _load_dotenv_file(_env_path)
    model_config = SettingsConfigDict(
        env_file=str(_env_path), env_file_encoding="utf-8", extra="ignore"
    )


settings = Settings()
