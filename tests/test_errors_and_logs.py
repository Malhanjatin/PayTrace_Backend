"""Errors and logs must not reveal anything."""

import logging
from pathlib import Path

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr, ValidationError

from app.core.settings import OwnerSettings, Settings
from app.features.auth import repository
from app.main import create_app
from scripts.make_env import fill_in
from tests.conftest import (
    LOGIN,
    ME,
    PASSWORD,
    PROXY_SECRET,
    ROOT,
    Shop,
    bearer,
    check_internal_error,
    sign_in,
)

pytestmark = pytest.mark.anyio

INTERNAL = "SELECT * FROM payments, postgres.internal.example:5432"


async def test_forced_error_reveals_nothing(
    client: AsyncClient,
    shop_a: Shop,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The user gets a code. The log says where it broke, without the message of the error."""
    token = await sign_in(client, shop_a)

    async def fail(*_: object) -> None:
        """Breaks in the way a careless library would."""
        raise RuntimeError(INTERNAL)

    monkeypatch.setattr(repository, "find_current_user", fail)
    response = await client.get(ME, headers=bearer(token))
    request_id = check_internal_error(response)
    assert request_id in caplog.text
    assert response.headers["cache-control"] == "no-store"
    assert "RuntimeError at" in caplog.text
    assert INTERNAL not in caplog.text


async def test_database_down_reveals_nothing(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """An unreachable database gives the same short answer."""
    url = "postgresql+asyncpg://someone:hidden-password@127.0.0.1:1/nothing"  # gitleaks:allow
    broken = Settings.model_validate({**settings.model_dump(), "database_url": url})
    app = create_app(broken)
    async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as client:
        response = await client.post(LOGIN, json={"email": "a@b.test", "password": PASSWORD})
    await app.state.database.close()
    request_id = check_internal_error(response)
    assert request_id in caplog.text
    assert "hidden-password" not in caplog.text


async def test_logs_hold_no_password_or_token(
    settings: Settings, shop_a: Shop, caplog: pytest.LogCaptureFixture
) -> None:
    """Even if someone turns on every detailed log, including the one with database rows."""
    for name in (None, "sqlalchemy", "sqlalchemy.engine", "sqlalchemy.pool", "asyncio"):
        caplog.set_level(logging.DEBUG, logger=name)
    app = create_app(settings)
    async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as client:
        await _use_login(client, shop_a, caplog)
    await app.state.database.close()


async def _use_login(client: AsyncClient, shop_a: Shop, caplog: pytest.LogCaptureFixture) -> None:
    """Signs in, fails to sign in in several ways, and looks for secrets in the log.

    Args:
        client: The client of the app with detailed logs.
        shop_a: The company whose user signs in.
        caplog: Everything that was logged.
    """
    token = await sign_in(client, shop_a)
    await client.get(ME, headers=bearer(token), params={"token": token})
    wrong = "wrong-password"
    await client.post(LOGIN, json={"email": shop_a.email, "password": wrong})
    await client.post(LOGIN, content=f'{{"email": 1, "password": "{wrong}"}}'.encode())
    ours = [record for record in caplog.records if not record.name.startswith("httpx")]
    text = "\n".join(record.getMessage() for record in ours)
    assert "/api/v1/auth/me" in text
    for secret in (
        PASSWORD,
        wrong,
        token,
        "Bearer",
        "argon2",
        PROXY_SECRET,
        shop_a.email,
    ):
        assert secret not in text


async def test_line_break_cannot_fake_a_log_line(
    client: AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    """A path with a line break stays on one line."""
    caplog.set_level(logging.INFO)
    await client.get("/x%0Afake")
    assert "'/x\\nfake' 404" in caplog.text


async def test_unknown_paths_and_methods(client: AsyncClient) -> None:
    """They get a short code, and a slash at the end never causes a redirect."""
    not_found = await client.get("/api/v1/nothing")
    assert (not_found.status_code, not_found.json()) == (404, {"error": "not_found"})
    assert (await client.get(f"{ME}/")).status_code == 404
    wrong_method = await client.get(LOGIN)
    assert (wrong_method.status_code, wrong_method.json()) == (405, {"error": "method_not_allowed"})


async def test_no_cors(client: AsyncClient) -> None:
    """Browsers get no permission to call the API."""
    response = await client.get(ME, headers={"Origin": "https://example.test"})
    assert not [name for name in response.headers if name.startswith("access-control")]


@pytest.mark.parametrize(("environment", "status"), [("production", 404), ("development", 200)])
async def test_docs_are_off_in_production(
    settings: Settings, environment: str, status: int
) -> None:
    """The API description is only for development."""
    app: FastAPI = create_app(settings.model_copy(update={"app_env": environment}))
    async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as client:
        for path in ("/docs", "/openapi.json"):
            assert (await client.get(path)).status_code == status
    await app.state.database.close()


@pytest.mark.parametrize("missing", ["APP_ENV", "DATABASE_URL", "FRONTEND_PROXY_SECRET"])
def test_missing_setting_stops_startup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, missing: str
) -> None:
    """A required setting has no default."""
    monkeypatch.chdir(tmp_path)  # There is no .env here.
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://localhost/x")
    monkeypatch.setenv("FRONTEND_PROXY_SECRET", PROXY_SECRET)
    Settings()  # Complete, so only the missing setting can cause the error below.
    monkeypatch.delenv(missing)
    with pytest.raises(ValidationError):
        create_app()


def test_setting_error_hides_the_value(monkeypatch: pytest.MonkeyPatch) -> None:
    """A wrong address does not put its password on the screen."""
    monkeypatch.setenv("DATABASE_URL", "mysql://user:hidden-password@host")  # gitleaks:allow
    with pytest.raises(ValidationError) as caught:
        Settings()
    assert "hidden-password" not in str(caught.value)


def test_make_env_replaces_every_placeholder() -> None:
    """Every generated file has its own passwords and keeps the comments."""
    template = (ROOT / ".env.example").read_text()
    first, second = fill_in(template), fill_in(template)
    assert first != second
    assert "=APP_PASSWORD" not in first
    assert ":OWNER_PASSWORD" not in first
    assert "=SUPERUSER_PASSWORD" not in first


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("localhost/x", True),
        ("db.example.test/x?ssl=verify-full", True),
        ("db.example.test/x?ssl=require", True),
        ("db.example.test/x", False),
        ("db.example.test/x?ssl=prefer", False),
        ("db.example.test/x?ssl=disable", False),
    ],
)
def test_production_needs_an_encrypted_database(
    settings: Settings, url: str, allowed: bool
) -> None:
    """In production a database on another machine is refused without encryption."""
    values = {
        **settings.model_dump(),
        "app_env": "production",
        "database_url": f"postgresql+asyncpg://{url}",
    }
    owner = {"database_owner_url": values["database_url"]}
    if allowed:
        Settings.model_validate(values)
        OwnerSettings.model_validate(owner)
    else:
        with pytest.raises(ValidationError, match="ssl"):
            Settings.model_validate(values)
        with pytest.raises(ValidationError, match="ssl"):
            OwnerSettings.model_validate(owner)


async def test_health_and_ready(client: AsyncClient, settings: Settings) -> None:
    """Both work without a token. Only /ready notices a missing database, and gives no detail."""
    for path in ("/health", "/ready"):
        response = await client.get(path)
        assert (response.status_code, response.json()) == (200, {"status": "ok"})
    broken = settings.model_copy(
        update={"database_url": SecretStr("postgresql+asyncpg://a:b@127.0.0.1:1/x")}
    )
    app = create_app(broken)
    async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as other:
        assert (await other.get("/health")).status_code == 200
        response = await other.get("/ready")
        assert (response.status_code, response.json()) == (503, {"error": "not_ready"})
    await app.state.database.close()
