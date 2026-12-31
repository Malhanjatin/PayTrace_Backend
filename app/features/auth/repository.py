"""Database queries for signing in.

This file only talks to the database. service.py decides when to call it. Each function works
inside a transaction that the caller has opened. All values are sent as query parameters, so text
from a user can never become SQL.
"""

import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID

from sqlalchemy import case, delete, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.features.auth.models import AuditLog, LoginAttempt, LoginSession

# The possible values of audit_logs.event.
type LoginEvent = Literal["login_succeeded", "login_failed", "login_blocked"]


@dataclass(frozen=True)
class LoginUser:
    """What is needed to check a password. It never leaves the server."""

    user_id: UUID
    tenant_id: UUID
    password_hash: str


@dataclass(frozen=True)
class CurrentUser:
    """Who a valid token belongs to. Private endpoints take the company from here only."""

    session_id: UUID
    user_id: UUID
    tenant_id: UUID
    email: str
    company_name: str


def email_key(email: str) -> bytes:
    """Names the counter of an email.

    Args:
        email: The email, after normalize_email.

    Returns:
        A hash, so the table does not list what people typed.
    """
    return hashlib.sha256(b"email\0" + email.encode()).digest()


def address_key(address: str) -> bytes:
    """Names the counter of a visitor's address.

    Args:
        address: The result of read_client_address.

    Returns:
        A hash. The word in front means it can never equal the key of an email.
    """
    return hashlib.sha256(b"address\0" + address.encode()).digest()


def mask_email(email: str) -> str:
    """Hides most of an email, for the audit log.

    Args:
        email: What the user typed. It can be a password typed into the wrong field.

    Returns:
        The first letter and the domain, such as "a***@shop.test", or "***" if the end does not look
        like a domain. A password such as "P@ssw0rd" has an "@" too.
    """
    name, at, domain = email.rpartition("@")
    is_domain = re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", domain)
    return f"{name[:1]}***@{domain}" if at and is_domain else "***"


async def count_attempt(db: AsyncSession, key: bytes, window: timedelta) -> int:
    """Counts one more login attempt.

    One statement does it all, so attempts sent at the same moment are all counted. If the last
    window is over, a new one starts at 1.

    Args:
        db: An open transaction.
        key: The result of email_key or address_key.
        window: How long attempts are counted together.

    Returns:
        The number of attempts in the current window, including this one.

    Raises:
        RuntimeError: The database returned nothing, which should never happen.
    """
    now = datetime.now(UTC)
    window_is_over = LoginAttempt.window_started_at <= now - window
    count: int | None = await db.scalar(
        insert(LoginAttempt)
        .values(key_hash=key, attempt_count=1, window_started_at=now)
        .on_conflict_do_update(
            index_elements=[LoginAttempt.key_hash],
            set_={
                "attempt_count": case((window_is_over, 1), else_=LoginAttempt.attempt_count + 1),
                "window_started_at": case(
                    (window_is_over, now), else_=LoginAttempt.window_started_at
                ),
            },
        )
        .returning(LoginAttempt.attempt_count)
    )
    if count is None:
        raise RuntimeError("The login attempt was not counted.")
    return count


async def delete_old_attempts(db: AsyncSession, window: timedelta) -> None:
    """Removes up to 10 finished windows, so made-up emails cannot fill the table.

    Call it after count_attempt. At that point it never has to wait for another transaction, because
    it skips locked rows, and so a deadlock is impossible.

    Args:
        db: The same transaction as count_attempt.
        window: The same window as count_attempt.
    """
    old = (
        select(LoginAttempt.key_hash)
        .where(LoginAttempt.window_started_at <= datetime.now(UTC) - window)
        .limit(10)
        .with_for_update(skip_locked=True)
    )
    await db.execute(
        delete(LoginAttempt)
        .where(LoginAttempt.key_hash.in_(old))
        .execution_options(synchronize_session=False)
    )


async def clear_attempts(db: AsyncSession, email: str) -> None:
    """Forgets the attempts for an email after a correct login.

    Args:
        db: An open transaction.
        email: The email, after normalize_email.
    """
    await db.execute(delete(LoginAttempt).where(LoginAttempt.key_hash == email_key(email)))


async def forgive_attempt(db: AsyncSession, address: str) -> None:
    """Takes back one attempt of an address after a correct login.

    The other attempts still count. Otherwise an attacker could reset the counter by signing in to
    their own account between guesses.

    Args:
        db: An open transaction.
        address: The result of read_client_address.
    """
    await db.execute(
        update(LoginAttempt)
        .where(LoginAttempt.key_hash == address_key(address), LoginAttempt.attempt_count > 0)
        .values(attempt_count=LoginAttempt.attempt_count - 1)
        .execution_options(synchronize_session=False)
    )


async def add_audit_log(
    db: AsyncSession, event: LoginEvent, email: str, address: str | None, user: LoginUser | None
) -> None:
    """Records a login attempt in audit_logs, without the full email.

    Args:
        db: A transaction for the user's company, or without a company if user is None. PostgreSQL
            refuses any other combination.
        event: What happened.
        email: What the user typed. It is masked before it is saved.
        address: The visitor's address, or None if it is not known.
        user: The account, or None if the email is unknown or was not looked up.
    """
    await db.execute(
        insert(AuditLog).values(
            event=event,
            masked_email=mask_email(email),
            address=address,
            tenant_id=user.tenant_id if user else None,
            user_id=user.user_id if user else None,
        )
    )


async def find_login_user(db: AsyncSession, email: str) -> LoginUser | None:
    """Finds the account for an email.

    The company is not known yet at this point. The database function auth_find_user runs with the
    owner's rights and returns only the row for this exact email.

    Args:
        db: An open transaction without a company.
        email: The email, after normalize_email.

    Returns:
        The account, or None if it does not exist or if the user or company is switched off.
    """
    row = (
        await db.execute(
            text("SELECT user_id, tenant_id, password_hash FROM auth_find_user(:email)"),
            {"email": email},
        )
    ).one_or_none()
    return LoginUser(*row) if row else None


async def find_current_user(db: AsyncSession, token_hash: bytes) -> CurrentUser | None:
    """Finds who a token belongs to. One query does it, because it runs on every private request.

    The database function auth_find_session returns only the row for this exact hash.

    Args:
        db: An open transaction without a company.
        token_hash: The result of hash_token.

    Returns:
        The user, or None if the token is unknown, expired or cancelled, or if the user or company
        is switched off.
    """
    row = (
        await db.execute(
            text(
                "SELECT session_id, user_id, tenant_id, email, company_name"
                " FROM auth_find_session(:token_hash)"
            ),
            {"token_hash": token_hash},
        )
    ).one_or_none()
    return CurrentUser(*row) if row else None


def add_session(db: AsyncSession, user: LoginUser, token_hash: bytes, expires_at: datetime) -> None:
    """Stores a new token for a user. It is saved when the transaction ends.

    Args:
        db: An open transaction for the user's company.
        user: Who signed in.
        token_hash: The result of hash_token. Never pass the token itself.
        expires_at: When the token stops working, in UTC.
    """
    db.add(
        LoginSession(
            tenant_id=user.tenant_id,
            user_id=user.user_id,
            token_hash=token_hash,
            expires_at=expires_at,
        )
    )


async def cancel_session(db: AsyncSession, session_id: UUID) -> None:
    """Marks one session as cancelled. auth_find_session no longer returns it from then on.

    Args:
        db: An open transaction for the user's company, so another company's session is never found.
        session_id: The session of the token that was sent.
    """
    await db.execute(
        update(LoginSession)
        .where(LoginSession.id == session_id, LoginSession.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
        .execution_options(synchronize_session=False)
    )
