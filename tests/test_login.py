"""POST /api/v1/auth/login."""

import asyncio
import statistics
import time
from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.security import PasswordChecker, hash_password, hash_token
from tests.conftest import LOGIN, MAX_ATTEMPTS, ME, PASSWORD, Shop, bearer, sign_in

pytestmark = pytest.mark.anyio

WRONG = {"error": "invalid_credentials"}


async def test_correct_login(client: AsyncClient, shop_a: Shop, owner: AsyncEngine) -> None:
    """200 has exactly the two agreed fields, sets no cookie and is never cached."""
    response = await client.post(LOGIN, json={"email": shop_a.email, "password": PASSWORD})
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"access_token", "expires_in"}
    assert isinstance(body["access_token"], str)
    assert 0 < len(body["access_token"]) < 3000
    assert body["expires_in"] == 3600
    async with owner.connect() as connection:
        lifetime = await connection.scalar(text("SELECT expires_at - now() FROM sessions"))
    assert timedelta(seconds=3590) < lifetime <= timedelta(seconds=3600)
    assert "set-cookie" not in response.headers
    assert response.headers["cache-control"] == "no-store"


async def test_email_is_trimmed_and_ignores_case(client: AsyncClient, shop_a: Shop) -> None:
    """Spaces around the email and capital letters do not matter."""
    email = f"  {shop_a.email.upper()} "
    response = await client.post(LOGIN, json={"email": email, "password": PASSWORD})
    assert response.status_code == 200


@pytest.mark.parametrize("password", [f" {PASSWORD}", f"{PASSWORD} ", PASSWORD.upper(), "x" * 1024])
async def test_wrong_password(client: AsyncClient, shop_a: Shop, password: str) -> None:
    """The password counts exactly as typed, including spaces."""
    response = await client.post(LOGIN, json={"email": shop_a.email, "password": password})
    assert (response.status_code, response.json()) == (401, WRONG)


async def test_unknown_email_looks_like_wrong_password(client: AsyncClient, shop_a: Shop) -> None:
    """Status, headers and body are the same for both."""
    known = await client.post(LOGIN, json={"email": shop_a.email, "password": "wrong"})
    unknown = await client.post(LOGIN, json={"email": "nobody@shop.test", "password": "wrong"})
    assert known.status_code == unknown.status_code == 401
    assert known.content == unknown.content
    assert known.headers == unknown.headers


async def test_unknown_email_takes_as_long(
    client: AsyncClient, shop_a: Shop, owner: AsyncEngine
) -> None:
    """Both do one full password check, so the answer time does not reveal who has an account."""
    times: dict[str, list[float]] = {shop_a.email: [], "nobody@shop.test": []}
    for _ in range(8):
        async with owner.begin() as connection:
            await connection.execute(text("DELETE FROM login_attempts"))
        for email, measured in times.items():
            started_at = time.perf_counter()
            await client.post(LOGIN, json={"email": email, "password": "wrong"})
            measured.append(time.perf_counter() - started_at)
    known, unknown = (statistics.median(measured) for measured in times.values())
    # Without the dummy check the unknown email would be many times faster.
    assert 0.5 < unknown / known < 2


@pytest.mark.parametrize("table", ["users", "tenants"])
async def test_switched_off_account(
    client: AsyncClient, shop_a: Shop, owner: AsyncEngine, table: str
) -> None:
    """A user or company that is switched off cannot sign in, and its token stops working."""
    token = await sign_in(client, shop_a)
    async with owner.begin() as connection:
        await connection.execute(text(f"UPDATE {table} SET is_active = false"))  # noqa: S608
    response = await client.post(LOGIN, json={"email": shop_a.email, "password": PASSWORD})
    assert (response.status_code, response.json()) == (401, WRONG)
    assert (await client.get(ME, headers=bearer(token))).status_code == 401


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json",
        b"[]",
        b"{}",
        b'{"email": "a@b.test"}',
        b'{"email": "", "password": "secret-value"}',  # gitleaks:allow
        b'{"email": "  ", "password": "secret-value"}',  # gitleaks:allow
        b'{"email": "a@b.test", "password": ""}',
        b'{"email": 5, "password": "secret-value"}',  # gitleaks:allow
        b'{"email": "a\\u0000@b.test", "password": "secret-value"}',  # gitleaks:allow
        b'{"email": "\\ud800@b.test", "password": "secret-value"}',  # gitleaks:allow
        b'{"email": "a@b.test", "password": "secret-value\\ud800"}',  # gitleaks:allow
        b'{"email": "' + b"a" * 255 + b'", "password": "secret-value"}',  # gitleaks:allow
        b'{"email": "a@b.test", "password": "secret-value' + b"x" * 1024 + b'"}',  # gitleaks:allow
    ],
)
async def test_invalid_input(client: AsyncClient, content: bytes) -> None:
    """422 never repeats the input, because that would show the password."""
    headers = {"Content-Type": "application/json"}
    response = await client.post(LOGIN, content=content, headers=headers)
    assert (response.status_code, response.json()) == (422, {"error": "invalid_request"})


async def test_unusual_password_characters(client: AsyncClient, shop_a: Shop) -> None:
    """NUL, emoji and very long passwords are checked and do not break anything."""
    for password in ("a\x00b", "🔑" * 1024):
        response = await client.post(LOGIN, json={"email": shop_a.email, "password": password})
        assert response.status_code == 401


async def test_huge_request_is_refused(client: AsyncClient) -> None:
    """A huge body is refused, with and without a Content-Length header."""

    async def chunks() -> AsyncIterator[bytes]:
        """Sends the body in parts, so its length is not announced."""
        for _ in range(100):
            yield b"x" * 1000

    for content in (b"x" * 100_000, chunks()):
        response = await client.post(LOGIN, content=content)
        assert (response.status_code, response.json()) == (413, {"error": "request_too_large"})


@pytest.mark.parametrize("email", ["ana@shop-a.test", "nobody@shop.test"])
async def test_too_many_attempts(
    client: AsyncClient, shop_a: Shop, owner: AsyncEngine, email: str
) -> None:
    """429 comes after five attempts, also for unknown emails and for the right password."""
    for _ in range(MAX_ATTEMPTS):
        response = await client.post(LOGIN, json={"email": email, "password": "wrong"})
        assert response.status_code == 401
    response = await client.post(LOGIN, json={"email": email.upper(), "password": PASSWORD})
    assert (response.status_code, response.json()) == (429, {"error": "too_many_attempts"})

    async with owner.begin() as connection:
        await connection.execute(
            text(
                "UPDATE login_attempts"
                " SET window_started_at = window_started_at - interval '16 minutes'"
            ),
        )
    response = await client.post(LOGIN, json={"email": email, "password": "wrong"})
    assert response.status_code == 401


async def test_limit_does_not_affect_other_accounts(
    client: AsyncClient, shop_a: Shop, shop_b: Shop
) -> None:
    """All requests come from the same server, so one account must not block another."""
    for _ in range(MAX_ATTEMPTS + 1):
        await client.post(LOGIN, json={"email": shop_a.email, "password": "wrong"})
    await sign_in(client, shop_b)


async def test_correct_login_resets_the_count(client: AsyncClient, shop_a: Shop) -> None:
    """Someone who mistypes sometimes is not blocked after a correct login."""
    for _ in range(2):
        for _ in range(MAX_ATTEMPTS - 1):
            await client.post(LOGIN, json={"email": shop_a.email, "password": "wrong"})
        await sign_in(client, shop_a)


async def test_attempts_at_the_same_moment_are_all_counted(
    client: AsyncClient, shop_a: Shop
) -> None:
    """Sending many guesses together does not give more tries."""
    body = {"email": shop_a.email, "password": "wrong"}
    responses = await asyncio.gather(*(client.post(LOGIN, json=body) for _ in range(12)))
    statuses = sorted(response.status_code for response in responses)
    assert statuses == [401] * MAX_ATTEMPTS + [429] * (12 - MAX_ATTEMPTS)


async def test_secrets_are_stored_as_hashes(
    client: AsyncClient, shop_a: Shop, owner: AsyncEngine
) -> None:
    """The database holds an Argon2id hash and a token hash, never the values themselves."""
    token = await sign_in(client, shop_a)
    async with owner.connect() as connection:
        password_hash = await connection.scalar(text("SELECT password_hash FROM users"))
        token_hash = await connection.scalar(text("SELECT token_hash FROM sessions"))
    assert password_hash.startswith("$argon2id$")
    assert token_hash == hash_token(token)
    # Plain bcrypt would treat these two as equal.
    checker = PasswordChecker()
    long_hash = await hash_password("x" * 72 + "a")
    assert await checker.matches("x" * 72 + "a", long_hash)
    assert not await checker.matches("x" * 72 + "b", long_hash)
