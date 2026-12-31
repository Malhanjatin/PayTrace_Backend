"""The database tables for companies, users, sessions, login limits and the audit log.

These classes describe the tables for queries. The tables themselves are created by the files in
migrations/versions/. Change both together. "uv run alembic check" finds differences.
"""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.tenancy import Base, TenantOwned


class Tenant(Base):
    """One company that uses PayTrace. Other tables point to it with tenant_id."""

    __tablename__ = "tenants"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    # Unsafe text. Users see it on their dashboard.
    name: Mapped[str] = mapped_column(Text)
    # False blocks every login and token of the company at once.
    is_active: Mapped[bool] = mapped_column(server_default="true")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class User(TenantOwned, Base):
    """One person who can sign in. Each person belongs to exactly one company."""

    __tablename__ = "users"
    # Lets other tables point to a user together with the company. See LoginSession.
    __table_args__ = (UniqueConstraint("tenant_id", "id"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    # In lower case. It is unique in all of PayTrace, because the login form asks for no company.
    email: Mapped[str] = mapped_column(Text, unique=True)
    # Argon2id. It includes the salt and the settings.
    password_hash: Mapped[str] = mapped_column(Text)
    # False blocks the login and all tokens of this user at once.
    is_active: Mapped[bool] = mapped_column(server_default="true")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class LoginSession(TenantOwned, Base):
    """One access token. A user can have several, for example one for each device.

    Only the hash of the token is stored, so a copy of this table opens nothing.
    """

    __tablename__ = "sessions"
    # Both columns together, so a session can never point to another company's user.
    __table_args__ = (
        ForeignKeyConstraint(["tenant_id", "user_id"], ["users.tenant_id", "users.id"]),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(index=True)
    # SHA-256 of the token.
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # After this moment the token is refused.
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # When the token was cancelled, or empty. A cancelled token is refused at once.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LoginAttempt(Base):
    """Counts login attempts, with one row per email and one per visitor's address.

    It has no company, because the email may be unknown. The keys are hashes, so the table does not
    list what people typed.
    """

    __tablename__ = "login_attempts"

    # Made by email_key or address_key in repository.py.
    key_hash: Mapped[bytes] = mapped_column(LargeBinary, primary_key=True)
    # Attempts since window_started_at.
    attempt_count: Mapped[int]
    # When the first attempt of this window happened.
    window_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class AuditLog(Base):
    """One security event, such as a failed login. The API can add rows but not read or change them.

    It is not TenantOwned, because an attempt with an unknown email has no company.
    """

    __tablename__ = "audit_logs"
    # The link contains the company too, so an entry cannot name another company's user.
    __table_args__ = (
        ForeignKeyConstraint(["tenant_id", "user_id"], ["users.tenant_id", "users.id"]),
        Index("ix_audit_logs_tenant_id_created_at", "tenant_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    # Empty if the email is unknown or the login was blocked before looking it up.
    tenant_id: Mapped[UUID | None] = mapped_column(ForeignKey("tenants.id"))
    user_id: Mapped[UUID | None]
    # One of the names in LoginEvent in repository.py.
    event: Mapped[str] = mapped_column(Text)
    # Only the first letter and the domain.
    masked_email: Mapped[str] = mapped_column(Text)
    # The visitor's address, or empty if the frontend did not send it.
    address: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
