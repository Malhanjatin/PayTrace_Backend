"""Shared test setup: a real PostgreSQL database with two made-up companies.

pytest finds the fixtures here by name. A test that has "shop_a" as a parameter gets an empty
database with that company in it. The functions at the end are normal helpers that tests import.
"""

from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient, Response
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine

from app.core.settings import Settings
from app.db.database import Database
from app.features.auth.admin import create_company, create_user
from app.main import create_app

ROOT = Path(__file__).resolve().parent.parent
# Paths and made-up values that many tests use.
LOGIN = "/api/v1/auth/login"
ME = "/api/v1/auth/me"
LOGOUT = "/api/v1/auth/logout"
PASSWORD = "made up password"  # gitleaks:allow
# Limits in the test settings. The one per address is small, so tests stay fast.
MAX_ATTEMPTS = 5
MAX_PER_ADDRESS = 8
PROXY_SECRET = "made-up-proxy-secret-for-tests-only"  # gitleaks:allow


class DatabaseUrls(BaseSettings):
    """Addresses of the test database, from the environment or .env."""

    model_config = SettingsConfigDict(env_file=ROOT / ".env", extra="ignore")

    test_database_url: str
    test_database_owner_url: str


@dataclass(frozen=True)
class Shop:
    """One made-up company with one user. The password is always PASSWORD."""

    tenant_id: UUID
    user_id: UUID
    email: str
    name: str


@pytest.fixture(scope="session")
def anyio_backend() -> str:
    """Runs the async tests on asyncio, like the real server."""
    return "asyncio"


@pytest.fixture(scope="session")
def urls() -> DatabaseUrls:
    """Creates the tables. Refuses any database that is not for tests, as tests empty it."""
    urls = DatabaseUrls()
    for url in (urls.test_database_url, urls.test_database_owner_url):
        assert (make_url(url).database or "").endswith("_test"), "Not a test database"
    config = Config(ROOT / "alembic.ini")
    config.attributes["url"] = urls.test_database_owner_url
    command.upgrade(config, "head")
    return urls


@pytest.fixture
async def owner(urls: DatabaseUrls) -> AsyncIterator[AsyncEngine]:
    """Connects as the owner, with empty tables. Row-Level Security does not limit the owner."""
    engine = create_async_engine(urls.test_database_owner_url)
    async with engine.begin() as connection:
        await connection.execute(
            text("TRUNCATE tenants, users, sessions, login_attempts, audit_logs")
        )
    yield engine
    await engine.dispose()


async def _add_shop(owner: AsyncEngine, name: str, email: str) -> Shop:
    """Creates a company with one user, in the same way as the admin script.

    Args:
        owner: The owner's database connection.
        name: The name of the company.
        email: The email of its user.

    Returns:
        The ids and names, for use in tests.
    """
    async with AsyncSession(owner) as db, db.begin():
        company = await create_company(db, name)
        user = await create_user(db, company.id, email, PASSWORD)
        return Shop(company.id, user.id, user.email, company.name)


@pytest.fixture
async def shop_a(owner: AsyncEngine) -> Shop:
    """The first company."""
    return await _add_shop(owner, "Shop A", "ana@shop-a.test")


@pytest.fixture
async def shop_b(owner: AsyncEngine) -> Shop:
    """The second company, which must never see data of the first."""
    return await _add_shop(owner, "Shop B", "ben@shop-b.test")


@pytest.fixture
def settings(urls: DatabaseUrls) -> Settings:
    """Settings for the app under test."""
    return Settings.model_validate(
        {
            "app_env": "development",
            "database_url": urls.test_database_url,
            "login_max_attempts": MAX_ATTEMPTS,
            "login_max_attempts_per_address": MAX_PER_ADDRESS,
            "frontend_proxy_secret": PROXY_SECRET,
            "token_lifetime_seconds": 3600,
        }
    )


@pytest.fixture
async def app(settings: Settings, owner: AsyncEngine) -> AsyncIterator[FastAPI]:
    """The real app, connected as the limited database user."""
    app = create_app(settings)
    yield app
    await app.state.database.close()


@pytest.fixture
def database(app: FastAPI) -> Database:
    """The app's own database connections."""
    database: Database = app.state.database
    return database


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    """Sends requests to the app without a network."""
    async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as client:
        yield client


async def sign_in(client: AsyncClient, shop: Shop) -> str:
    """Signs in with the right password and fails the test if that does not work.

    Args:
        client: The client that sends the request.
        shop: The company whose user signs in.

    Returns:
        The access token.
    """
    response = await client.post(LOGIN, json={"email": shop.email, "password": PASSWORD})
    assert response.status_code == 200
    token: str = response.json()["access_token"]
    return token


def bearer(token: str) -> dict[str, str]:
    """Builds the header that the frontend sends.

    Args:
        token: The access token.

    Returns:
        The Authorization header.
    """
    return {"Authorization": f"Bearer {token}"}


def check_internal_error(response: Response) -> str:
    """Checks that a 500 holds only a code and a request id.

    Args:
        response: The answer to check.

    Returns:
        The request id, to look it up in the log.
    """
    body = response.json()
    assert response.status_code == 500
    assert set(body) == {"error", "request_id"}
    assert body["error"] == "internal_error"
    request_id: str = body["request_id"]
    return request_id
