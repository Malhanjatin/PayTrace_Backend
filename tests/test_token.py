"""GET /api/v1/auth/me, signing out, and every way in which a token can be wrong."""

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.core.security import new_token
from app.features.auth.admin import AdminError, cancel_sessions, create_company, create_user
from tests.conftest import LOGIN, LOGOUT, ME, PASSWORD, Shop, bearer, sign_in

pytestmark = pytest.mark.anyio

REFUSED = (401, {"error": "unauthorized"})


async def test_me(client: AsyncClient, shop_a: Shop, shop_b: Shop) -> None:
    """Each user sees their own email and company, and nothing else."""
    for shop in (shop_a, shop_b):
        response = await client.get(ME, headers=bearer(await sign_in(client, shop)))
        assert response.status_code == 200
        assert response.json() == {"email": shop.email, "company_name": shop.name}
        assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        "Bearer",
        "Bearer ",
        "Bearer invented",
        "Bearer " + "é" * 43,
        "Bearer " + "x" * 5000,
        "Basic " + "x" * 43,
        f"Bearer {new_token()}",
    ],
)
async def test_missing_or_invalid_token(client: AsyncClient, header: str | None) -> None:
    """A token that is missing or that we never made gets 401."""
    headers = {} if header is None else {b"Authorization": header.encode("latin-1")}
    response = await client.get(ME, headers=headers)
    assert (response.status_code, response.json()) == REFUSED


@pytest.mark.parametrize("change", ["expires_at = now()", "revoked_at = now()"])
async def test_expired_or_cancelled_token(
    client: AsyncClient, shop_a: Shop, owner: AsyncEngine, change: str
) -> None:
    """A token stops working the moment it expires or is cancelled."""
    token = await sign_in(client, shop_a)
    assert (await client.get(ME, headers=bearer(token))).status_code == 200
    async with owner.begin() as connection:
        await connection.execute(text(f"UPDATE sessions SET {change}"))  # noqa: S608
    response = await client.get(ME, headers=bearer(token))
    assert (response.status_code, response.json()) == REFUSED


async def test_logout_cancels_only_this_token(
    client: AsyncClient, shop_a: Shop, shop_b: Shop
) -> None:
    """The token stops working at once. The user's other devices and other companies keep theirs."""
    token = await sign_in(client, shop_a)
    others = [await sign_in(client, shop_a), await sign_in(client, shop_b)]
    response = await client.post(LOGOUT, headers=bearer(token))
    assert (response.status_code, response.content) == (204, b"")
    assert response.headers["cache-control"] == "no-store"
    for again in (await client.get(ME, headers=bearer(token)), await client.post(LOGOUT)):
        assert (again.status_code, again.json()) == REFUSED
    assert (await client.post(LOGOUT, headers=bearer(token))).status_code == 401
    for other in others:
        assert (await client.get(ME, headers=bearer(other))).status_code == 200


async def test_logout_ignores_other_sessions_in_the_request(
    client: AsyncClient, shop_a: Shop, shop_b: Shop, owner: AsyncEngine
) -> None:
    """Shop B cannot sign Shop A out, whatever ids it sends along."""
    token_a, token_b = await sign_in(client, shop_a), await sign_in(client, shop_b)
    async with owner.connect() as connection:
        query = text("SELECT id FROM sessions WHERE tenant_id = :id")
        session_id = str(await connection.scalar(query, {"id": shop_a.tenant_id}))
    names = {"session_id": session_id, "tenant_id": str(shop_a.tenant_id)}
    response = await client.post(LOGOUT, headers=bearer(token_b), params=names, json=names)
    assert response.status_code == 204
    assert (await client.get(ME, headers=bearer(token_a))).status_code == 200


async def test_admin_cancels_sessions(
    client: AsyncClient, shop_a: Shop, shop_b: Shop, owner: AsyncEngine
) -> None:
    """The admin script signs one user out everywhere and nobody else."""
    tokens = [await sign_in(client, shop_a), await sign_in(client, shop_a)]
    other = await sign_in(client, shop_b)
    async with AsyncSession(owner) as db, db.begin():
        assert await cancel_sessions(db, shop_a.email.upper()) == 2
    for token in tokens:
        assert (await client.get(ME, headers=bearer(token))).status_code == 401
    assert (await client.get(ME, headers=bearer(other))).status_code == 200


async def test_admin_refuses_bad_accounts(owner: AsyncEngine, shop_a: Shop) -> None:
    """Short passwords, bad emails and emails that are taken are refused."""
    bad = [
        ("new@shop-a.test", "short"),
        ("no-at-sign", PASSWORD),
        (shop_a.email.upper(), PASSWORD),
    ]
    async with AsyncSession(owner) as db, db.begin():
        for email, password in bad:
            with pytest.raises(AdminError):
                await create_user(db, shop_a.tenant_id, email, password)


async def test_script_in_company_name_is_unchanged(client: AsyncClient, owner: AsyncEngine) -> None:
    """Unsafe text comes back exactly as stored. The frontend shows it as plain text."""
    name = "<script>alert(1)</script>"
    async with AsyncSession(owner) as db, db.begin():
        company = await create_company(db, name)
        await create_user(db, company.id, "script@hostile.test", PASSWORD)
    login = await client.post(LOGIN, json={"email": "script@hostile.test", "password": PASSWORD})
    response = await client.get(ME, headers=bearer(login.json()["access_token"]))
    assert response.headers["content-type"] == "application/json"
    assert response.json()["company_name"] == name
