"""Secure one-time CLI script to bootstrap the initial Empathy Guru administrator.

Usage:
    python scripts/create_initial_admin.py --name "Admin Name" --username admin --email admin@example.com

Password is prompted securely via getpass (never hardcoded or echoed).
"""

import argparse
import getpass
import re
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from auth import UserStore  # noqa: E402
from pymongo.errors import DuplicateKeyError, PyMongoError  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Create the initial Empathy Guru administrator account.")
    parser.add_argument("--name", required=True, help="Full name of the administrator")
    parser.add_argument("--username", required=True, help="Admin username (3-30 lowercase alphanumeric/underscore)")
    parser.add_argument("--email", required=True, help="Admin email address")
    parser.add_argument(
        "--allow-additional",
        action="store_true",
        help="Allow creating an admin even if one already exists in the database.",
    )
    args = parser.parse_args()

    name = args.name.strip()
    username = args.username.strip().lower()
    email = args.email.strip().lower()

    if not name:
        print("Error: Name cannot be empty.", file=sys.stderr)
        return 1
    if not re.fullmatch(r"[a-z0-9_]{3,30}", username):
        print("Error: Username must be 3-30 characters of a-z, 0-9, or _.", file=sys.stderr)
        return 1
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        print("Error: Please provide a valid email address.", file=sys.stderr)
        return 1

    password = getpass.getpass("Enter administrator password (min 8 characters): ")
    confirm = getpass.getpass("Confirm administrator password: ")
    if password != confirm:
        print("Error: Passwords do not match.", file=sys.stderr)
        return 1
    if len(password) < 8:
        print("Error: Password must contain at least 8 characters.", file=sys.stderr)
        return 1

    store = UserStore()
    try:
        existing_admins = [u for u in store.list_users() if u.get("role") == "admin"]
        if existing_admins and not args.allow_additional:
            print(
                f"Aborted: {len(existing_admins)} administrator account(s) already exist. "
                "Use the Admin Management panel (POST /api/users/admin) or pass --allow-additional.",
                file=sys.stderr,
            )
            return 1

        created = store.create_admin(name=name, username=username, email=email, password=password)
        print(f"Administrator account created successfully: {created['username']} ({created['email']})")
        return 0
    except DuplicateKeyError:
        print("Error: An account with that username or email already exists.", file=sys.stderr)
        return 1
    except PyMongoError as exc:
        print(f"Database error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
