"""Container entry point that loads Docker secrets before importing the app."""
from __future__ import annotations

import os
import sys
from pathlib import Path


def _load_secret(name: str) -> str | None:
    secret_path = os.environ.get(f"{name}_FILE")
    if not secret_path:
        return os.environ.get(name)
    try:
        value = Path(secret_path).read_text(encoding="utf-8").rstrip("\r\n")
    except OSError:
        raise RuntimeError(f"Configured {name}_FILE secret is unavailable.") from None
    if not value:
        raise RuntimeError(f"Configured {name}_FILE secret is empty.")
    os.environ[name] = value
    return value


def _configure_database_url() -> None:
    if os.environ.get("DATABASE_URL"):
        return
    password = _load_secret("DATABASE_PASSWORD")
    if password is None:
        return
    required = ("DATABASE_HOST", "DATABASE_NAME", "DATABASE_USER")
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        raise RuntimeError("Database host, name, and user must be configured with DATABASE_PASSWORD_FILE.")
    try:
        port = int(os.environ.get("DATABASE_PORT", "5432"))
    except ValueError:
        raise RuntimeError("DATABASE_PORT must be a valid TCP port.") from None
    if not 1 <= port <= 65535:
        raise RuntimeError("DATABASE_PORT must be a valid TCP port.")
    from sqlalchemy.engine import URL

    os.environ["DATABASE_URL"] = URL.create(
        "postgresql+psycopg",
        username=os.environ["DATABASE_USER"],
        password=password,
        host=os.environ["DATABASE_HOST"],
        port=port,
        database=os.environ["DATABASE_NAME"],
    ).render_as_string(hide_password=False)


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    command = arguments.pop(0) if arguments else "api"
    _load_secret("JWT_SECRET")
    _configure_database_url()
    if command == "migrate":
        from app.db.migrate import main as migration_main
        return migration_main(arguments)
    if command != "api" or arguments:
        print("Usage: python -m app.container_start [api|migrate <operation>]", file=sys.stderr)
        return 2
    import uvicorn

    uvicorn.run(
        "app.main:app", host=os.environ.get("BACKEND_HOST", "0.0.0.0"),
        port=int(os.environ.get("BACKEND_PORT", "8000")), workers=1,
        proxy_headers=False, timeout_graceful_shutdown=30,
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1)
