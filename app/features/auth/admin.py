"""Creating accounts and ending sessions, for the admin script in app/cli.py.

These functions need the database owner's connection and see all companies. Never call them from an
endpoint. They do not save by themselves: the caller opens and ends the transaction.
"""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import CursorResult, delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.features.auth.models import LoginSession, Tenant, User
from app.features.auth.schemas import MAX_EMAIL_LENGTH, MAX_PASSWORD_LENGTH
from app.features.auth.service import normalize_email

# Only for new passwords. A login does not check it, because its answer must not depend on it.
MIN_PASSWORD_LENGTH = 12


class AdminError(Exception):
    """A mistake by the administrator. The message is shown to them."""


async def create_company(db: AsyncSession, name: str) -> Tenant:
    """Creates a company.

    Args:
        db: An open transaction of the owner.
        name: The name that users see. Two companies may have the same one.

    Returns:
        The new company with its id.

    Raises:
        AdminError: The name is empty or has control characters.
    """
    name = name.strip()
    if not name or not name.isprintable():
        raise AdminError("The company needs a name without control characters.")
    company = Tenant(name=name)
    db.add(company)
    await db.flush()
    return company


async def create_user(db: AsyncSession, company_id: UUID, email: str, password: str) -> User:
    """Creates a user in a company.

    Args:
        db: An open transaction of the owner.
        company_id: The id that create_company returned.
        email: The email for signing in. It is stored in lower case.
        password: The password, 12 to 1024 characters. Only its hash is stored.

    Returns:
        The new user.

    Raises:
        AdminError: The email or password is not acceptable, the company does not exist, or the
            email already has an account in any company.
    """
    email = normalize_email(email)
    if "@" not in email or not email.isprintable() or len(email) > MAX_EMAIL_LENGTH:
        raise AdminError("This is not a valid email.")
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise AdminError(
            f"The password needs {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH} characters."
        )
    if await db.get(Tenant, company_id) is None:
        raise AdminError("There is no company with this id.")
    if await db.scalar(select(User.id).where(User.email == email)):
        raise AdminError("This email already has an account.")
    user = User(tenant_id=company_id, email=email, password_hash=await hash_password(password))
    db.add(user)
    await db.flush()
    return user


async def cancel_sessions(db: AsyncSession, email: str) -> int:
    """Cancels all valid tokens of a user, so they stop working at once.

    Args:
        db: An open transaction of the owner.
        email: The user's email, in upper or lower case.

    Returns:
        How many tokens were cancelled.

    Raises:
        AdminError: There is no account with this email.
    """
    user_id = await db.scalar(select(User.id).where(User.email == normalize_email(email)))
    if user_id is None:
        raise AdminError("There is no account with this email.")
    now = datetime.now(UTC)
    result = await db.execute(
        update(LoginSession)
        .where(
            LoginSession.user_id == user_id,
            LoginSession.revoked_at.is_(None),
            LoginSession.expires_at > now,
        )
        .values(revoked_at=now)
    )
    assert isinstance(result, CursorResult)  # noqa: S101 - tells mypy the type
    return result.rowcount


async def delete_old_sessions(db: AsyncSession, days: int = 30) -> int:
    """Deletes sessions that expired long ago. They cannot be used anyway, but fill the table.

    Args:
        db: An open transaction of the owner.
        days: How long ago a session must have expired.

    Returns:
        How many sessions were deleted.
    """
    limit = datetime.now(UTC) - timedelta(days=days)
    result = await db.execute(delete(LoginSession).where(LoginSession.expires_at < limit))
    assert isinstance(result, CursorResult)  # noqa: S101 - tells mypy the type
    return result.rowcount
