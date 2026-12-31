"""Tells Alembic how to connect. Alembic runs this file for every command.

It connects as the owner paytrace_owner, because the API's own user may not change tables.
"""

import asyncio

from alembic import context
from sqlalchemy import Connection
from sqlalchemy.ext.asyncio import create_async_engine

import app.features.auth.models  # noqa: F401 - registers the tables
from app.core.settings import OwnerSettings
from app.db.tenancy import Base


def run(connection: Connection) -> None:
    """Runs the migrations on an open connection, all in one transaction.

    Args:
        connection: The connection. Alembic needs the synchronous kind.
    """
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()


async def main() -> None:
    """Connects to the database and runs the migrations.

    The address comes from DATABASE_OWNER_URL. Tests pass their own in the attributes instead.
    """
    url = context.config.attributes.get("url")
    if url is None:
        url = OwnerSettings().database_owner_url.get_secret_value()
    engine = create_async_engine(
        url,
        hide_parameters=True,
        # Waiting longer for a locked table would also block everyone who needs that table.
        connect_args={"timeout": 10, "server_settings": {"lock_timeout": "5000"}},
    )
    async with engine.connect() as connection:
        await connection.run_sync(run)
    await engine.dispose()


asyncio.run(main())
