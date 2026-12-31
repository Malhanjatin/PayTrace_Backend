"""Database connections for the API.

Every query runs inside transaction(), which tells PostgreSQL which company it is for. Together
with tenancy.py and the Row-Level Security rules in migrations/, this keeps companies apart.
"""

from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.tenancy import TENANT_KEY, TenantSession

# Limit for one connection attempt or one query. The middleware limits the whole request.
_TIMEOUT_SECONDS = 4

# True if the current database user is a superuser, may skip Row-Level Security, or owns a table. An
# owner is not limited by Row-Level Security either.
_ROLE_IS_TOO_POWERFUL = text("""
    SELECT r.rolsuper OR r.rolbypassrls OR EXISTS (
        SELECT 1 FROM pg_class c
        WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
          AND pg_has_role(current_user, c.relowner, 'MEMBER')
    )
    FROM pg_roles r WHERE r.rolname = current_user
""")

# Names of tables that have a tenant_id column but no Row-Level Security.
_UNPROTECTED_TABLES = text("""
    SELECT c.relname FROM pg_class c
    JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
      AND NOT c.relrowsecurity
""")


class UnsafeDatabaseError(RuntimeError):
    """The database is not set up safely, so the API must not start."""


class Database:
    """Holds the connection pool and opens transactions. The app has one of these."""

    def __init__(self, url: str, pool_size: int = 10) -> None:
        # hide_parameters keeps emails and hashes out of error messages.
        """Prepares the pool. The first connection is made later, with the first query.

        Args:
            url: The database address for the limited user paytrace_app.
            pool_size: How many connections can be open at once. Others wait for a free one.
        """
        self._engine = create_async_engine(
            url,
            hide_parameters=True,
            pool_pre_ping=True,  # Replaces connections that broke, for example after a restart.
            pool_size=pool_size,
            max_overflow=0,  # Opening extra connections during a flood would only slow it down.
            pool_timeout=_TIMEOUT_SECONDS,
            connect_args={
                "timeout": _TIMEOUT_SECONDS,
                "command_timeout": _TIMEOUT_SECONDS,
                # PostgreSQL stops by itself too, even if this program cannot tell it to.
                "server_settings": {
                    "statement_timeout": str(_TIMEOUT_SECONDS * 1000),
                    "idle_in_transaction_session_timeout": "10000",
                },
            },
        )
        # expire_on_commit=False keeps loaded values readable after the transaction has ended.
        self._sessions = async_sessionmaker(
            self._engine, sync_session_class=TenantSession, expire_on_commit=False
        )

    @asynccontextmanager
    async def transaction(self, tenant_id: UUID | None) -> AsyncIterator[AsyncSession]:
        """Opens a transaction for one company, or for none if the company is not known.

        It is saved when the block ends normally and undone when an error leaves the block.

        The company is set with is_local=true, so PostgreSQL forgets it when the transaction ends
        and the next user of the same connection cannot inherit it. Without a company it is set to
        empty, so both cases take the same steps and the same time.

        Args:
            tenant_id: The company, or None.

        Yields:
            A session for queries. It adds the company filter by itself.
        """
        async with self._sessions(info={TENANT_KEY: tenant_id}) as session, session.begin():
            value = str(tenant_id) if tenant_id else ""
            await session.execute(select(func.set_config("app.tenant_id", value, True)))
            yield session

    def tenant_transaction(self, tenant_id: UUID) -> AbstractAsyncContextManager[AsyncSession]:
        """Opens a transaction for one company.

        Args:
            tenant_id: The company. Take it from a checked login or token only, never from the
                request.

        Returns:
            The transaction, for use with "async with".
        """
        return self.transaction(tenant_id)

    def public_transaction(self) -> AbstractAsyncContextManager[AsyncSession]:
        """Opens a transaction without a company. Private tables cannot be read in it.

        Returns:
            The transaction, for use with "async with".
        """
        return self.transaction(None)

    async def check_safety(self) -> None:
        """Checks at startup that company isolation cannot be bypassed.

        Raises:
            UnsafeDatabaseError: The database user has too many rights, the tables are missing, or a
                table with a tenant_id has no Row-Level Security.
        """
        async with self.public_transaction() as session:
            if await session.scalar(_ROLE_IS_TOO_POWERFUL):
                raise UnsafeDatabaseError("DATABASE_URL must use a user that owns no tables.")
            if await session.scalar(text("SELECT to_regclass('public.tenants') IS NULL")):
                raise UnsafeDatabaseError("Tables are missing. Run: uv run alembic upgrade head")
            tables = (await session.scalars(_UNPROTECTED_TABLES)).all()
            if tables:
                raise UnsafeDatabaseError(f"No Row-Level Security on: {', '.join(tables)}")

    async def is_reachable(self) -> bool:
        """Asks the database for a simple answer. Used by /ready.

        Returns:
            False if there is no connection or no answer in time.
        """
        try:
            async with self.public_transaction() as session:
                return bool(await session.scalar(text("SELECT 1")) == 1)
        except SQLAlchemyError, OSError:
            return False

    async def close(self) -> None:
        """Closes all connections. Called when the API stops."""
        await self._engine.dispose()
