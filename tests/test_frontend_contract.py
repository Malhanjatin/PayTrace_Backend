"""What the Next.js frontend expects, so a change here that would break it fails first.

The frontend's own tests use a made-up copy of this API (tests/support/mockFastApi.cjs there). These
tests compare the real API with that copy and with the checks in the frontend's code.
"""

import re

import pytest
from fastapi import FastAPI
from httpx import AsyncClient, Response

from tests.conftest import (
    LOGIN,
    LOGOUT,
    MAX_ATTEMPTS,
    ME,
    PASSWORD,
    PROXY_SECRET,
    Shop,
    bearer,
    sign_in,
)
from tests.test_security_rules import find_routes

pytestmark = pytest.mark.anyio

# Paths that lib/getPrivate.ts agrees to call. Any other path counts as "not found" there.
SAFE_PATH = re.compile(r"/api/v1(?:/[A-Za-z0-9_-]+)+")
# The headers that fastApiLogin.ts sends with a login, and with no other request.
VISITOR = {"X-PayTrace-Client-IP": "203.0.113.5", "X-PayTrace-Proxy-Secret": PROXY_SECRET}


def answer(response: Response) -> tuple[int, object]:
    """Returns the status and JSON of an answer, to compare both at once."""
    return response.status_code, response.json()


@pytest.mark.parametrize("headers", [{}, VISITOR])
async def test_login_answer(client: AsyncClient, shop_a: Shop, headers: dict[str, str]) -> None:
    """fastApiLogin.ts needs a text and a positive number, with and without the address."""
    body = {"email": shop_a.email, "password": PASSWORD}
    response = await client.post(LOGIN, json=body, headers=headers)
    assert response.status_code == 200
    login = response.json()
    assert set(login) == {"access_token", "expires_in"}
    # The token becomes a cookie, so it may hold only characters that are allowed there.
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", login["access_token"])
    assert type(login["expires_in"]) is int and login["expires_in"] > 0


async def test_login_refusals(client: AsyncClient, shop_a: Shop) -> None:
    """Each status leads to a message on the login page, so it must stay the same."""
    good = {"email": shop_a.email, "password": PASSWORD}
    wrong = (401, {"error": "invalid_credentials"})
    invalid = (422, {"error": "invalid_request"})
    assert answer(await client.post(LOGIN, json={**good, "tenant_id": "x"})) == invalid
    assert answer(await client.post(LOGIN, json={**good, "email": "nobody@shop.test"})) == wrong
    for _ in range(MAX_ATTEMPTS):
        assert answer(await client.post(LOGIN, json={**good, "password": "wrong"})) == wrong
    blocked = await client.post(LOGIN, json=good)
    assert answer(blocked) == (429, {"error": "too_many_attempts"})


async def test_session_answers(client: AsyncClient, shop_a: Shop) -> None:
    """requireSession.ts needs both texts, and a 401 to send the user to the login page."""
    token = bearer(await sign_in(client, shop_a))
    me = {"email": shop_a.email, "company_name": shop_a.name}
    assert answer(await client.get(ME, headers=token)) == (200, me)
    # What the frontend's mock mode puts in the cookie. It must open nothing here.
    for invented in ("mock.anything", "invented-value"):
        refused = await client.get(ME, headers=bearer(invented))
        assert answer(refused) == (401, {"error": "unauthorized"})
    missing = await client.get("/api/v1/orders/A-1001", headers=token)
    assert answer(missing) == (404, {"error": "not_found"})


async def test_frontend_can_call_every_endpoint(app: FastAPI) -> None:
    """The frontend refuses unusual paths, so an endpoint that has one could never be used."""
    paths = {path for _, path in find_routes(app) if path.startswith("/api/")}
    assert {LOGIN, LOGOUT, ME} <= paths
    for path in paths:
        assert SAFE_PATH.fullmatch(re.sub(r"\{\w+\}", "A-1001", path)), path
