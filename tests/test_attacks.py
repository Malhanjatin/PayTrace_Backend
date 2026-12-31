"""Attacks on the login: floods, faked addresses, lockouts and slow uploads."""

import asyncio
import json
import threading
import time
from collections.abc import AsyncIterator

import pytest
from fastapi import FastAPI
from httpx import AsyncClient, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.core import middleware, security
from app.core.client_address import ADDRESS_HEADER, SECRET_HEADER
from app.features.auth.admin import delete_old_sessions
from app.features.auth.repository import mask_email
from app.features.auth.service import MAX_WAITING_LOGINS
from tests.conftest import (
    LOGIN,
    MAX_ATTEMPTS,
    MAX_PER_ADDRESS,
    ME,
    PASSWORD,
    PROXY_SECRET,
    Shop,
    bearer,
    sign_in,
)

pytestmark = pytest.mark.anyio


async def attempt(
    client: AsyncClient,
    email: str,
    address: str,
    password: str = "wrong",  # noqa: S107
    secret: str = PROXY_SECRET,
) -> Response:
    """Tries to sign in as the frontend would for a visitor.

    Args:
        client: The client that sends the request.
        email: The email to try.
        address: The visitor's address.
        password: The password to try. It is wrong unless a test passes another one.
        secret: The proof of being the frontend. It is right unless a test passes another one.

    Returns:
        The answer of the login endpoint.
    """
    headers = {ADDRESS_HEADER: address, SECRET_HEADER: secret}
    return await client.post(LOGIN, json={"email": email, "password": password}, headers=headers)


async def test_one_password_on_many_accounts(client: AsyncClient, shop_a: Shop) -> None:
    """One visitor is stopped after a few accounts, while another can still sign in."""
    for number in range(MAX_PER_ADDRESS):
        response = await attempt(client, f"user{number}@shop.test", "203.0.113.5")
        assert response.status_code == 401
    blocked = await attempt(client, shop_a.email, "203.0.113.5", PASSWORD)
    assert (blocked.status_code, blocked.json()) == (429, {"error": "too_many_attempts"})
    assert (await attempt(client, shop_a.email, "203.0.113.6", PASSWORD)).status_code == 200


async def test_blocked_visitor_cannot_lock_more_accounts(client: AsyncClient, shop_a: Shop) -> None:
    """After an address is blocked, its attempts no longer count against the email."""
    for number in range(MAX_PER_ADDRESS):
        await attempt(client, f"user{number}@shop.test", "203.0.113.5")
    for _ in range(MAX_ATTEMPTS + 1):
        await attempt(client, shop_a.email, "203.0.113.5")
    await sign_in(client, shop_a)


async def test_own_account_does_not_reset_the_address(client: AsyncClient, shop_a: Shop) -> None:
    """Signing in to a real account between guesses gives no extra guesses."""
    statuses = []
    for number in range(MAX_PER_ADDRESS + 1):
        response = await attempt(client, f"user{number}@shop.test", "203.0.113.5")
        statuses.append(response.status_code)
        await attempt(client, shop_a.email, "203.0.113.5", PASSWORD)
    assert statuses == [401] * MAX_PER_ADDRESS + [429]


@pytest.mark.parametrize(
    ("first", "second"),
    [("2001:db8:1:2::1", "2001:db8:1:2:ffff::9"), ("203.0.113.5", "::ffff:203.0.113.5")],
)
async def test_one_visitor_with_many_spellings(
    client: AsyncClient, first: str, second: str
) -> None:
    """Changing IPv6 addresses inside one block, or the spelling, does not help."""
    for number in range(MAX_PER_ADDRESS):
        await attempt(client, f"user{number}@shop.test", first)
    assert (await attempt(client, "other@shop.test", second)).status_code == 429


async def test_faked_address_is_ignored(client: AsyncClient, owner: AsyncEngine) -> None:
    """Without the right secret nobody can blame another address or hide their own."""
    for number, secret in enumerate(("", "wrong", PROXY_SECRET[:-1], "é")):
        headers = {ADDRESS_HEADER: b"203.0.113.5", SECRET_HEADER: secret.encode()}
        body = {"email": f"user{number}@shop.test", "password": "wrong"}
        response = await client.post(
            LOGIN, json=body, headers={name.encode(): value for name, value in headers.items()}
        )
        assert response.status_code == 401
    await client.post(
        LOGIN,
        json={"email": "last@shop.test", "password": "wrong"},
        headers={"X-Forwarded-For": "203.0.113.5"},
    )
    await attempt(client, "broken@shop.test", "not an address")
    async with owner.connect() as connection:
        addresses = await connection.scalars(text("SELECT DISTINCT address FROM audit_logs"))
        assert addresses.all() == [None]


async def test_flood_does_not_build_an_endless_queue(client: AsyncClient, shop_a: Shop) -> None:
    """Too many logins at once get a quick 503, and the server works again afterwards."""
    token = await sign_in(client, shop_a)
    total = MAX_WAITING_LOGINS * 3
    bodies = [{"email": f"user{number}@shop.test", "password": "x"} for number in range(total)]
    logins = [asyncio.create_task(client.post(LOGIN, json=body)) for body in bodies]
    await asyncio.sleep(0.05)
    started_at = time.perf_counter()
    assert (await client.get(ME, headers=bearer(token))).status_code == 200
    assert time.perf_counter() - started_at < 1, "The flood slows down people who are signed in"
    responses = await asyncio.gather(*logins)
    assert {response.status_code for response in responses} == {401, 503}
    busy = next(response for response in responses if response.status_code == 503)
    assert busy.json() == {"error": "busy"}
    after = await client.post(LOGIN, json={"email": "after@shop.test", "password": "x"})
    assert after.status_code == 401


async def test_password_check_does_not_block_other_requests(
    client: AsyncClient, shop_a: Shop, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Argon2 runs in another thread, so the event loop stays free for other requests."""
    threads: list[int] = []

    def remember_thread(password_hash: str, password: str) -> bool:
        """Notes where the check runs, and then does the real check."""
        threads.append(threading.get_ident())
        return verify(password_hash, password)

    verify = security._verify
    monkeypatch.setattr(security, "_verify", remember_thread)
    await sign_in(client, shop_a)
    assert len(threads) == 1
    assert threads[0] != threading.get_ident()


async def test_slow_upload_is_stopped(client: AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Someone who sends a request very slowly cannot keep it open forever."""
    monkeypatch.setattr(middleware, "MAX_SECONDS", 0.2)

    async def slowly() -> AsyncIterator[bytes]:
        """Sends a little and then waits."""
        yield b'{"email": '
        await asyncio.sleep(30)

    started_at = time.perf_counter()
    response = await client.post(LOGIN, content=slowly())
    assert response.status_code == 500
    assert time.perf_counter() - started_at < 5


@pytest.mark.parametrize(
    "content",
    [
        b"[" * 30_000,
        b'{"a":' * 6_000,
        b'{"email":' + b"9" * 30_000 + b"}",
        b'{"email": NaN, "password": "x"}',
        b'{"email": "\xff", "password": "x"}',
        json.dumps({"email": {"$ne": None}, "password": ["x"]}).encode(),
        json.dumps({"email": "a@b.test", "password": "x", "is_admin": True}).encode(),
    ],
)
async def test_strange_json_is_refused(client: AsyncClient, content: bytes) -> None:
    """Deep nesting, huge numbers, broken text and extra fields never cause a failure."""
    headers = {"Content-Type": "application/json"}
    response = await client.post(LOGIN, content=content, headers=headers)
    assert response.status_code in {400, 422}
    assert set(response.json()) == {"error"}


async def test_audit_log(client: AsyncClient, shop_a: Shop, owner: AsyncEngine) -> None:
    """Every kind of attempt is recorded once, with a masked email and the right company."""
    address = "203.0.113.5"
    await attempt(client, shop_a.email, address, PASSWORD)
    await attempt(client, "nobody@shop.test", address)
    for _ in range(MAX_ATTEMPTS + 3):
        await client.post(LOGIN, json={"email": shop_a.email, "password": "wrong"})
    async with owner.connect() as connection:
        rows = await connection.execute(
            text(
                "SELECT event, masked_email, address, tenant_id, user_id, count(*)"
                " FROM audit_logs GROUP BY 1, 2, 3, 4, 5"
            )
        )
    known = (shop_a.tenant_id, shop_a.user_id)
    assert {tuple(row) for row in rows} == {
        ("login_succeeded", "a***@shop-a.test", address, *known, 1),
        ("login_failed", "n***@shop.test", address, None, None, 1),
        ("login_failed", "a***@shop-a.test", None, *known, MAX_ATTEMPTS),
        # A flood adds one entry and not one per attempt.
        ("login_blocked", "a***@shop-a.test", None, None, None, 1),
    }


def test_mask_email() -> None:
    """Someone may type their password into the email field, so other text is hidden fully."""
    assert mask_email("ana@shop.test") == "a***@shop.test"
    for password in ("my secret password", "P@ssw0rd", "a@b@c", "x@Secret.Word1"):
        assert mask_email(password) == "***"


async def test_old_sessions_are_deleted(
    client: AsyncClient, shop_a: Shop, owner: AsyncEngine
) -> None:
    """The cleanup removes sessions that expired long ago and keeps valid ones."""
    await sign_in(client, shop_a)
    async with owner.begin() as connection:
        await connection.execute(
            text("UPDATE sessions SET expires_at = now() - interval '31 days'")
        )
    token = await sign_in(client, shop_a)
    async with AsyncSession(owner) as db, db.begin():
        assert await delete_old_sessions(db) == 1
    assert (await client.get(ME, headers=bearer(token))).status_code == 200


async def test_every_error_is_safe(app: FastAPI, client: AsyncClient) -> None:
    """Odd methods and paths get a short code and the safe headers."""
    for method in ("GET", "PUT", "DELETE", "TRACE", "OPTIONS", "FAKE"):
        for path in (LOGIN, "/api/v1/../../etc/passwd", "/.env", "/%00", "/" + "a" * 5000):
            response = await client.request(method, path)
            assert response.status_code in {404, 405}
            assert set(response.json()) == {"error"}
            assert response.headers["cache-control"] == "no-store"
