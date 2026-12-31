"""Admin script, because PayTrace has no sign up.

    uv run python -m app.cli create-company "Shop A"
    uv run python -m app.cli create-user --company-id <id> --email ana@shop-a.test
    uv run python -m app.cli cancel-sessions --email ana@shop-a.test
    uv run python -m app.cli delete-old-sessions

It connects as the database owner, who can see all companies. This file handles the command line.
The work itself is in features/auth/admin.py.
"""

import argparse
import asyncio
from getpass import getpass
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.core.settings import OwnerSettings
from app.features.auth import admin


def _parse_arguments() -> argparse.Namespace:
    """Reads the command and its options. Wrong ones end the script with a help text.

    A password is never an option, because it would stay in the shell history.

    Returns:
        The options, with the name of the command in "command".
    """
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    company = commands.add_parser("create-company", help="create a company and show its id")
    company.add_argument("name")
    user = commands.add_parser("create-user", help="create a user, asks for the password")
    user.add_argument("--company-id", type=UUID, required=True)
    user.add_argument("--email", required=True)
    cancel = commands.add_parser("cancel-sessions", help="sign a user out everywhere")
    cancel.add_argument("--email", required=True)
    commands.add_parser("delete-old-sessions", help="delete sessions expired for 30 days")
    return parser.parse_args()


def _ask_password() -> str:
    """Asks for a password twice without showing it.

    Returns:
        The password.

    Raises:
        AdminError: The two are different.
    """
    password = getpass("Password: ")
    if getpass("Repeat password: ") != password:
        raise admin.AdminError("The passwords are different.")
    return password


async def _run(options: argparse.Namespace, password: str) -> str:
    """Runs one command in one transaction. If it fails, nothing is saved.

    Args:
        options: The result of _parse_arguments.
        password: The new password for create-user, and empty for other commands.

    Returns:
        The message to show.
    """
    url = OwnerSettings().database_owner_url.get_secret_value()
    engine = create_async_engine(
        url,
        hide_parameters=True,  # Keeps emails and hashes out of error messages.
        # In seconds. A cleanup may take longer than a query of the API.
        connect_args={"timeout": 10, "command_timeout": 60},
    )
    try:
        async with AsyncSession(engine, expire_on_commit=False) as db, db.begin():
            if options.command == "create-company":
                company = await admin.create_company(db, options.name)
                return f"Created company {company.name} with id {company.id}"
            if options.command == "create-user":
                user = await admin.create_user(db, options.company_id, options.email, password)
                return f"Created user {user.email}"
            if options.command == "delete-old-sessions":
                return f"Deleted {await admin.delete_old_sessions(db)} session(s)"
            return f"Cancelled {await admin.cancel_sessions(db, options.email)} session(s)"
    finally:
        await engine.dispose()


def main() -> None:
    """Runs the script. A mistake is shown as one line and gives exit code 1.

    Raises:
        SystemExit: The administrator made a mistake, such as using an email twice.
    """
    options = _parse_arguments()
    try:
        password = _ask_password() if options.command == "create-user" else ""
        print(asyncio.run(_run(options, password)))
    except admin.AdminError as error:
        raise SystemExit(f"Error: {error}") from None


if __name__ == "__main__":
    main()
