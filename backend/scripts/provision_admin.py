from __future__ import annotations

import argparse
from getpass import getpass

from sqlalchemy.exc import IntegrityError

from app.db.session import SessionLocal
from app.models.user import User
from app.schemas.auth import RegisterRequest
from app.utils.security import hash_password


def provision_admin(email: str, full_name: str, password: str, confirmation: str) -> bool:
    payload = RegisterRequest(email=email, full_name=full_name.strip(), password=password)
    if not payload.full_name:
        raise ValueError("A non-empty administrator name is required.")
    if confirmation != str(payload.email):
        raise ValueError("Confirmation must exactly match the administrator email.")
    if not password:
        raise ValueError("A non-empty administrator password is required.")

    db = SessionLocal()
    try:
        if db.query(User).filter(User.email == str(payload.email)).first() is not None:
            raise ValueError("An account with this email already exists; no account was changed.")
        db.add(User(
            email=str(payload.email),
            full_name=payload.full_name,
            password_hash=hash_password(payload.password),
            role="admin",
            is_active=True,
        ))
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise ValueError("An account with this email already exists; no account was changed.") from exc
        return True
    finally:
        db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision a new SentinelAI administrator account.")
    parser.add_argument("email", help="Email address for the new administrator account")
    args = parser.parse_args()

    full_name = input("Administrator full name: ").strip()
    confirmation = input("Type the administrator email to confirm: ").strip()
    password = getpass("New administrator password: ")
    repeated_password = getpass("Confirm administrator password: ")
    if password != repeated_password:
        parser.error("The entered passwords do not match.")

    try:
        provision_admin(args.email, full_name, password, confirmation)
    except ValueError as exc:
        parser.error(str(exc))
    print("Administrator account created. No existing account was changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
