"""Explicit deployment migration command: ``python -m app.db.migrate``."""
from __future__ import annotations

import argparse
import sys

from app.db.deployment_migrations import (
    LATEST_REVISION,
    downgrade_database,
    migration_status,
    upgrade_database,
)
from app.db.session import engine


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Explicit SentinelAI database schema operations")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status", help="Show current schema revision and pending count")
    commands.add_parser("upgrade", help="Apply pending additive migrations in order")
    downgrade = commands.add_parser("downgrade", help="Run only supported, data-preserving downgrades")
    downgrade.add_argument("--to", dest="target_revision", required=True,
                           help="Revision to keep; use 'base' only when every downgrade is safe")
    args = parser.parse_args(argv)

    try:
        if args.command == "upgrade":
            applied = upgrade_database(engine)
            print(f"Applied {len(applied)} migration(s); latest revision is {LATEST_REVISION}.")
            return 0
        if args.command == "downgrade":
            target = "" if args.target_revision == "base" else args.target_revision
            removed = downgrade_database(engine, target)
            print(f"Removed {len(removed)} migration(s); database records were preserved by migration guards.")
            return 0
        status = migration_status(engine)
        print(f"schema_ready={str(status['ready']).lower()} current_revision={status['current_revision'] or 'none'} "
              f"latest_revision={status['latest_revision']} pending_count={status['pending_count']}")
        if status["reason"]:
            print(str(status["reason"]))
        return 0 if status["ready"] else 2
    except Exception as exc:
        # Database driver exception strings can contain connection credentials.
        print(f"Database schema operation failed ({type(exc).__name__}); inspect server-side logs.", file=sys.stderr)
        return 1
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
