"""One company must never see or change another company's data."""

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from app.db.database import Database, UnsafeDatabaseError
from app.db.tenancy import MissingTenantError
from app.features.auth.models import LoginSession
from tests.conftest import LOGIN, ME, PASSWORD, DatabaseUrls, Shop, bearer, sign_in

pytestmark = pytest.mark.anyio

COUNT_WITHOUT_FILTER = text("SELECT count(*) FROM sessions")


async def test_tenant_id_from_the_request_is_ignored(
    client: AsyncClient, shop_a: Shop, shop_b: Shop
) -> None:
    """Naming another company in the query or a header does nothing. In the body it is refused."""
    other = str(shop_a.tenant_id)
    login = await client.post(
        LOGIN,
        json={"email": shop_b.email, "password": PASSWORD},
        params={"tenant_id": other},
        headers={"X-Tenant-Id": other},
    )
    assert login.status_code == 200
    body = {"email": shop_b.email, "password": PASSWORD, "tenant_id": other}
    refused = await client.post(LOGIN, json=body)
    assert (refused.status_code, refused.json()) == (422, {"error": "invalid_request"})
    response = await client.get(
        ME,
        params={"tenant_id": other},
        headers={**bearer(login.json()["access_token"]), "X-Tenant-Id": other, "tenant_id": other},
    )
    assert response.json() == {"email": shop_b.email, "company_name": shop_b.name}


async def test_row_level_security_blocks_a_forgotten_filter(
    client: AsyncClient, database: Database, shop_a: Shop, shop_b: Shop
) -> None:
    """Raw SQL without a filter still sees only one company, and none if no company is set."""
    await sign_in(client, shop_a)
    await sign_in(client, shop_a)
    await sign_in(client, shop_b)
    async with database.tenant_transaction(shop_b.tenant_id) as db:
        assert await db.scalar(COUNT_WITHOUT_FILTER) == 1
        changed = await db.execute(
            text("UPDATE sessions SET revoked_at = now() RETURNING tenant_id")
        )
        assert changed.scalars().all() == [shop_b.tenant_id]
    async with database.public_transaction() as db:
        assert await db.scalar(COUNT_WITHOUT_FILTER) == 0


async def test_shared_session_adds_the_filter(
    client: AsyncClient, database: Database, shop_a: Shop, shop_b: Shop
) -> None:
    """The app's own filter works even if Row-Level Security would let everything through."""
    await sign_in(client, shop_a)
    await sign_in(client, shop_b)
    async with database.tenant_transaction(shop_b.tenant_id) as db:
        # Pointing Row-Level Security at Shop A leaves only the app's filter for Shop B.
        await db.execute(select(func.set_config("app.tenant_id", str(shop_a.tenant_id), True)))
        assert await db.scalar(COUNT_WITHOUT_FILTER) == 1
        assert (await db.scalars(select(LoginSession))).all() == []


async def test_company_is_forgotten_by_a_pooled_connection(
    client: AsyncClient, urls: DatabaseUrls, shop_a: Shop
) -> None:
    """The next user of the same connection does not inherit the company, also after an error."""
    await sign_in(client, shop_a)
    database = Database(urls.test_database_url, pool_size=1)
    backend = text("SELECT pg_backend_pid()")
    try:
        async with database.tenant_transaction(shop_a.tenant_id) as db:
            first = await db.scalar(backend)
            assert await db.scalar(COUNT_WITHOUT_FILTER) == 1
        # Looks at the connection directly, because public_transaction would clear the company too.
        async with database._engine.connect() as connection:
            assert await connection.scalar(backend) == first
            company = await connection.scalar(text("SELECT current_setting('app.tenant_id')"))
            assert company == ""
        with pytest.raises(ZeroDivisionError):
            async with database.tenant_transaction(shop_a.tenant_id):
                raise ZeroDivisionError
        async with database.public_transaction() as db:
            assert await db.scalar(backend) == first
            assert await db.scalar(COUNT_WITHOUT_FILTER) == 0
    finally:
        await database.close()


async def test_private_table_needs_a_company(database: Database, shop_a: Shop) -> None:
    """A query on a private table fails loudly when no company is set."""
    with pytest.raises(MissingTenantError):
        async with database.public_transaction() as db:
            await db.scalars(select(LoginSession))


async def test_cannot_write_for_another_company(
    database: Database, shop_a: Shop, shop_b: Shop
) -> None:
    """The app refuses such a row, and so does PostgreSQL if the app's check is skipped."""
    row = {
        "tenant_id": shop_a.tenant_id,
        "user_id": shop_a.user_id,
        "token_hash": b"x",
        "expires_at": datetime.now(UTC) + timedelta(hours=1),
    }
    with pytest.raises(MissingTenantError):
        async with database.tenant_transaction(shop_b.tenant_id) as db:
            db.add(LoginSession(**row))
    with pytest.raises(DBAPIError, match="row-level security"):
        async with database.tenant_transaction(shop_b.tenant_id) as db:
            await db.execute(
                text(
                    "INSERT INTO sessions (id, tenant_id, user_id, token_hash, expires_at) VALUES"
                    " (gen_random_uuid(), :tenant_id, :user_id, :token_hash, :expires_at)"
                ),
                row,
            )


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT * FROM users",
        "SELECT * FROM tenants",
        "SELECT * FROM audit_logs",
        "UPDATE audit_logs SET event = ''",
        "DELETE FROM audit_logs",
        "DELETE FROM sessions",
        "UPDATE sessions SET expires_at = now()",
        "ALTER TABLE sessions DISABLE ROW LEVEL SECURITY",
        "SET ROLE paytrace_owner",
        "CREATE TABLE public.extra (id int)",
    ],
)
async def test_database_user_has_few_rights(
    database: Database, shop_a: Shop, statement: str
) -> None:
    """The API's user cannot list password hashes or switch the protection off."""
    with pytest.raises(DBAPIError, match=r"permission denied|must be owner"):
        async with database.tenant_transaction(shop_a.tenant_id) as db:
            await db.execute(text(statement))


async def test_startup_check(database: Database, urls: DatabaseUrls, owner: AsyncEngine) -> None:
    """The API starts with its own user, but not as the owner or with an unprotected table."""
    await database.check_safety()
    as_owner = Database(urls.test_database_owner_url)
    try:
        with pytest.raises(UnsafeDatabaseError, match="owns no tables"):
            await as_owner.check_safety()
    finally:
        await as_owner.close()
    async with owner.begin() as connection:
        await connection.execute(text("CREATE TABLE forgotten (tenant_id uuid)"))
    try:
        with pytest.raises(UnsafeDatabaseError, match="forgotten"):
            await database.check_safety()
    finally:
        async with owner.begin() as connection:
            await connection.execute(text("DROP TABLE forgotten"))
