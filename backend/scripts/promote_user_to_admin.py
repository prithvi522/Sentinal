"""Operator-only promotion of one existing account to the administrator role.

This command requires direct backend/database operator access and an exact-email
confirmation. It does not create an account, issue a token, or alter API guards.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sqlalchemy import func

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.db.session import SessionLocal
from app.models.user import User


def promote_user_to_admin(email: str, *, confirmation: str) -> bool:
    requested_email = email.strip()
    if not requested_email or confirmation.strip().casefold() != requested_email.casefold():
        raise ValueError("Confirmation must exactly match the selected account email.")

    db = SessionLocal()
    try:
        user = db.query(User).filter(func.lower(User.email) == requested_email.casefold()).first()
        if user is None:
            raise LookupError("No existing account matches that email.")
        if not user.is_active:
            raise ValueError("Inactive accounts cannot be promoted.")
        if user.role == "admin":
            return False
        user.role = "admin"
        db.commit()
        return True
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Promote one existing SentinelAI account to admin.")
    parser.add_argument("email", help="Email of the one existing account to promote")
    args = parser.parse_args()
    print("This operator action grants administrator access to exactly one existing account.")
    confirmation = input("Type the account email again to confirm: ")
    try:
        changed = promote_user_to_admin(args.email, confirmation=confirmation)
    except (LookupError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print("Account promoted to admin." if changed else "Account already has the admin role.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
