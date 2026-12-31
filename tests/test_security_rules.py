"""Rules from SECURITY.md that must also hold for code that is added later.

Several tests find endpoints, tables and rules by themselves, so new code is checked without a new
test. When one fails after you add an endpoint, read the comments of PUBLIC, NO_ID and RECORDS.
"""

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Awaitable, Callable, Iterable

import pytest
from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core.settings import Settings
from app.main import create_app
from tests.conftest import (
    LOGIN,
    LOGOUT,
    ME,
    PASSWORD,
    Shop,
    bearer,
    check_internal_error,
    sign_in,
)

pytestmark = pytest.mark.anyio

type Route = tuple[str, str]
type AddRecord = Callable[[AsyncEngine, Shop], Awaitable[dict[str, str]]]

# Endpoints that work without a token. Adding one here is a security decision.
PUBLIC: set[Route] = {("POST", LOGIN), ("GET", "/health"), ("GET", "/ready")}

# Private endpoints that take no id at all, not in the path, query or body, and return no list.
NO_ID: set[Route] = {("GET", ME), ("POST", LOGOUT)}

# For every other endpoint: a function that creates a record for a shop and returns
# the path values, such as {"order_id": "A-1001"}. The tests below fail if an endpoint is missing.
# An endpoint that takes an id in its query or body, or returns a list, needs its own test as well.
RECORDS: dict[Route, AddRecord] = {}


def find_routes(app: FastAPI) -> set[Route]:
    """Lists every endpoint of the app, including those hidden from the API description.

    Args:
        app: The app to look at.

    Returns:
        Pairs such as ("GET", "/api/v1/auth/me").
    """
    found: set[Route] = set()
    for route in iter_route_contexts(app.routes):
        path, methods = getattr(route, "path", None), getattr(route, "methods", None)
        assert path and methods, f"Cannot check this kind of route: {route!r}"
        found |= {(method, path) for method in methods if method != "HEAD"}
    return found


def unregistered(routes: Iterable[Route]) -> set[Route]:
    """Finds the private endpoints that nobody has classified yet.

    Args:
        routes: The result of find_routes.

    Returns:
        The endpoints that are not in PUBLIC, NO_ID or RECORDS.
    """
    return set(routes) - PUBLIC - NO_ID - RECORDS.keys()


@pytest.fixture
async def production_app(settings: Settings, app: FastAPI) -> FastAPI:
    """The app in production mode, without /docs. It shares nothing with the other app."""
    return create_app(settings.model_copy(update={"app_env": "production"}))


async def test_every_endpoint_needs_a_token(production_app: FastAPI, client: AsyncClient) -> None:
    """A new endpoint that forgets get_current_user fails here."""
    routes = find_routes(production_app)
    assert {("POST", LOGIN), ("GET", ME)} <= routes, "Route discovery does not work"
    for method, path in routes - PUBLIC:
        response = await client.request(method, path.replace("{", "").replace("}", ""))
        assert response.status_code == 401, f"{method} {path} works without a token"


async def test_other_company_gets_404(
    production_app: FastAPI, client: AsyncClient, owner: AsyncEngine, shop_a: Shop, shop_b: Shop
) -> None:
    """Shop B gets the same 404 for a Shop A record as for one that does not exist."""
    routes = find_routes(production_app)
    assert not unregistered(routes), "Add these endpoints to RECORDS or NO_ID"
    token_a, token_b = await sign_in(client, shop_a), await sign_in(client, shop_b)
    for (method, path), add_record in RECORDS.items():
        values = await add_record(owner, shop_a)
        missing = path.format(**dict.fromkeys(values, "does-not-exist"))
        path = path.format(**values)
        other = await client.request(method, path, headers=bearer(token_b))
        nothing = await client.request(method, missing, headers=bearer(token_b))
        assert other.status_code == nothing.status_code == 404
        assert other.content == nothing.content
        own = await client.request(method, path, headers=bearer(token_a))
        assert own.status_code != 404, "Shop A cannot reach its own record, so this proves nothing"


async def test_discovery_notices_a_forgotten_endpoint(production_app: FastAPI) -> None:
    """Proves that the test above fails when someone adds an endpoint and forgets to register it."""

    async def read_order(order_id: str) -> str:
        """Stands in for a new endpoint."""
        return order_id

    # The id is in the path of the first, and in the query of the second.
    paths = ("/api/v1/orders/{order_id}", "/api/v1/reports")
    for path in paths:
        production_app.add_api_route(path, read_order, include_in_schema=False)
    assert unregistered(find_routes(production_app)) == {("GET", path) for path in paths}


def make_jwt(algorithm: str, claims: dict[str, object], key: bytes = b"secret") -> str:
    """Builds a JWT by hand, to try as a forged token. PayTrace never issues one.

    Args:
        algorithm: "none" for an unsigned token, or "HS256".
        claims: The content, such as the user and company to pretend to be.
        key: The attacker's own key.

    Returns:
        The token.
    """

    def encode(part: bytes) -> str:
        """Encodes one part as base64url."""
        return base64.urlsafe_b64encode(part).rstrip(b"=").decode()

    head = encode(json.dumps({"alg": algorithm, "typ": "JWT"}).encode())
    content = f"{head}.{encode(json.dumps(claims).encode())}"
    if algorithm == "none":
        return f"{content}."
    return f"{content}.{encode(hmac.digest(key, content.encode(), hashlib.sha256))}"


async def test_forged_tokens_are_refused(client: AsyncClient, shop_a: Shop) -> None:
    """Changed, unsigned and wrong-audience tokens get the same 401."""
    token = await sign_in(client, shop_a)
    claims: dict[str, object] = {
        "sub": str(shop_a.user_id),
        "tenant_id": str(shop_a.tenant_id),
        "exp": int(time.time()) + 600,
    }
    # A middle character is changed, because the last one also holds unused bits.
    changed = token[:20] + ("A" if token[20] != "A" else "B") + token[21:]
    forged = [
        changed,
        token[:-1],
        token + "A",
        make_jwt("none", claims),
        make_jwt("HS256", {**claims, "aud": "another-service"}),
    ]
    for value in forged:
        response = await client.get(ME, headers=bearer(value))
        assert (response.status_code, response.json()) == (401, {"error": "unauthorized"})
    assert (await client.get(ME, headers=bearer(token))).status_code == 200


@pytest.mark.parametrize(
    "attack",
    ["' OR '1'='1", "'; DROP TABLE users; --", "x' UNION SELECT id, id, email FROM users --"],
)
async def test_sql_injection_does_nothing(
    client: AsyncClient, shop_a: Shop, owner: AsyncEngine, attack: str
) -> None:
    """SQL in the email, password or token is only text."""
    for body in (
        {"email": attack, "password": PASSWORD},
        {"email": shop_a.email + attack, "password": PASSWORD},
        {"email": shop_a.email, "password": attack},
    ):
        response = await client.post(LOGIN, json=body)
        assert (response.status_code, response.json()) == (401, {"error": "invalid_credentials"})
    assert (await client.get(ME, headers=bearer(attack))).status_code == 401
    async with owner.connect() as connection:
        assert await connection.scalar(text("SELECT count(*) FROM users")) == 1


async def test_links_between_private_tables_include_the_company(owner: AsyncEngine) -> None:
    """Every foreign key between two private tables contains tenant_id on both sides."""
    query = text("""
        SELECT c.conrelid::regclass::text, c.conname, EXISTS (
            SELECT 1 FROM unnest(c.conkey, c.confkey) AS pair (here, there)
            JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = pair.here
            JOIN pg_attribute b ON b.attrelid = c.confrelid AND b.attnum = pair.there
            WHERE a.attname = 'tenant_id' AND b.attname = 'tenant_id'
        )
        FROM pg_constraint c
        WHERE c.contype = 'f' AND c.connamespace = 'public'::regnamespace
          AND c.confrelid <> 'public.tenants'::regclass
    """)
    async with owner.connect() as connection:
        links = (await connection.execute(query)).all()
    assert links, "The query finds no links, so it proves nothing"
    assert [tuple(link[:2]) for link in links if not link[2]] == []


async def test_slow_database_ends_safely(
    client: AsyncClient, shop_a: Shop, owner: AsyncEngine
) -> None:
    """A stuck database gives a short error before the frontend's 10 seconds, then recovers."""
    token = await sign_in(client, shop_a)
    async with owner.begin() as connection:
        await connection.execute(text("LOCK TABLE sessions IN ACCESS EXCLUSIVE MODE"))
        started_at = time.perf_counter()
        response = await client.get(ME, headers=bearer(token))
        seconds = time.perf_counter() - started_at
    check_internal_error(response)
    assert seconds < 9
    assert (await client.get(ME, headers=bearer(token))).status_code == 200


async def test_production_has_no_debug_or_mock_mode(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No such setting exists. If you add one, make production refuse it and test that instead."""
    names = [name for name in Settings.model_fields if "debug" in name or "mock" in name]
    assert names == []
    monkeypatch.setenv("DEBUG", "true")
    monkeypatch.setenv("MOCK_AUTH", "true")
    assert create_app(settings.model_copy(update={"app_env": "production"})).debug is False


async def test_policies_and_views_are_safe(owner: AsyncEngine) -> None:
    """Every private table has only the known rule, and no view reads around it."""
    own = "(tenant_id = ( SELECT current_tenant_id() AS current_tenant_id))"
    allowed = {
        "tenants": (own.replace("tenant_id =", "id =", 1), None),
        "users": (own, None),
        "sessions": (own, None),
        # Writing without a company is allowed for unknown emails. The API cannot read the table.
        "audit_logs": (own, f"(NOT {own.replace(' = ', ' IS DISTINCT FROM ', 1)})"),
    }
    async with owner.connect() as connection:
        policies = await connection.execute(
            text("SELECT tablename, qual, with_check FROM pg_policies WHERE schemaname = 'public'")
        )
        assert sorted((name, (using, check)) for name, using, check in policies) == sorted(
            allowed.items()
        )
        views = "SELECT count(*) FROM pg_class WHERE relkind IN ('v', 'm')"
        views += " AND relnamespace = 'public'::regnamespace"
        assert await connection.scalar(text(views)) == 0
