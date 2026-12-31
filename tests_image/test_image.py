"""Runs the production image as it runs when hosted, with its own empty database.

    docker build -t paytrace-backend . && uv run pytest tests_image

What is tested is exactly what gets published. The variable IMAGE chooses another image, and
release.yml uses it to test the published one again. The development database is not touched.
"""

import os
import re
import secrets
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
IMAGE = os.environ.get("IMAGE", "paytrace-backend")
DATABASE_IMAGE = "paytrace-db-for-image-tests"
EMAIL = "ana@shop-a.test"
PASSWORD = "made up password"
# Made for this run only. The containers are gone afterwards.
OWNER, APP, PROXY = (secrets.token_hex(24) for _ in range(3))
# The same limits that DEPLOYMENT.md asks for.
LIMITS = "--read-only --cap-drop ALL --security-opt no-new-privileges:true --memory 512m"
LIMITS += " --pids-limit 200"
DATABASE = "@localhost:5432/paytrace"
SETTINGS = {
    "APP_ENV": "production",
    "DATABASE_URL": f"postgresql+asyncpg://paytrace_app:{APP}{DATABASE}",
    "FRONTEND_PROXY_SECRET": PROXY,
}


def docker(
    *arguments: str, env: dict[str, str] | None = None, stdin: str = ""
) -> subprocess.CompletedProcess[str]:
    """Runs docker.

    Args:
        *arguments: What to pass to docker.
        env: Extra variables. "--env NAME" passes one on without showing it in the command.
        stdin: Text to type into the program.

    Returns:
        The exit code, with normal output and errors together in stdout.
    """
    return subprocess.run(  # noqa: S603 - fixed program
        ["docker", *arguments],  # noqa: S607
        env={**os.environ, **(env or {})},
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=300,
    )


def run_docker(*arguments: str, env: dict[str, str] | None = None, stdin: str = "") -> str:
    """Runs docker and fails the test if it does not work. See docker().

    Returns:
        Everything it printed.
    """
    result = docker(*arguments, env=env, stdin=stdin)
    assert result.returncode == 0, result.stdout
    return result.stdout.strip()


def pass_on(settings: dict[str, str]) -> list[str]:
    """Builds the options that give a container these settings, by name only."""
    return [option for name in settings for option in ("--env", name)]


def run_in_image(command: str) -> str:
    """Runs one shell command in a new container and returns what it printed."""
    return docker("run", "--rm", "--entrypoint", "sh", IMAGE, "-c", command).stdout.strip()


@pytest.fixture(scope="module")
def database() -> Iterator[str]:
    """Starts a new database, creates the tables with the image, and adds one account.

    The API joins the network of this container, so for the API the database is on localhost and the
    production rule about encryption is met. That is also why this container opens port 8010.
    """
    folder = ROOT / "docker"
    run_docker(
        *("build", "--quiet", "--tag", DATABASE_IMAGE, "--file", str(folder / "db.Dockerfile")),
        str(folder),
    )
    passwords = {
        "POSTGRES_PASSWORD": secrets.token_hex(24),
        "PAYTRACE_OWNER_PASSWORD": OWNER,
        "PAYTRACE_APP_PASSWORD": APP,
    }
    script = f"{folder}/init-db.sh:/docker-entrypoint-initdb.d/init-db.sh:ro"
    container = run_docker(
        *("run", "--detach", "--publish", "127.0.0.1::8010", "--volume", script),
        *(*pass_on(passwords), DATABASE_IMAGE),
        env=passwords,
    )
    try:
        # It listens on TCP only after init-db.sh has finished.
        for _ in range(60):
            if docker("exec", container, "pg_isready", "-h", "127.0.0.1").returncode == 0:
                break
            time.sleep(0.5)
        owner = {"DATABASE_OWNER_URL": f"postgresql+asyncpg://paytrace_owner:{OWNER}{DATABASE}"}
        once = (
            *("run", "--rm", "--interactive", "--network", f"container:{container}"),
            *(*LIMITS.split(), *pass_on(owner), IMAGE),
        )
        run_docker(*once, "alembic", "upgrade", "head", env=owner)
        cli = (*once, "python", "-m", "app.cli")
        created = run_docker(*cli, "create-company", "Shop A", env=owner)
        company = created.rsplit(" ", 1)[-1]
        create_user = (*cli, "create-user", "--company-id", company, "--email", EMAIL)
        run_docker(*create_user, env=owner, stdin=f"{PASSWORD}\n{PASSWORD}\n")
        yield container
    finally:
        docker("rm", "--force", "--volumes", container)


@pytest.fixture(scope="module")
def api(database: str) -> Iterator[str]:
    """Starts the API in production mode with every limit switched on."""
    container = run_docker(
        *("run", "--detach", "--network", f"container:{database}", *LIMITS.split()),
        *(*pass_on(SETTINGS), IMAGE),
        env=SETTINGS,
    )
    yield container
    docker("rm", "--force", container)


@pytest.fixture(scope="module")
def client(api: str, database: str) -> Iterator[httpx.Client]:
    """Sends requests to the container over the network, like the frontend."""
    address = run_docker("port", database, "8010")
    with httpx.Client(base_url=f"http://{address}", timeout=10) as client:
        for _ in range(60):
            try:
                client.get("/health")
                break
            except httpx.TransportError:
                time.sleep(0.5)
        else:
            pytest.fail(docker("logs", api).stdout)
        yield client


def test_server_is_not_root_and_cannot_change_its_code() -> None:
    """Someone who breaks in cannot install or change anything."""
    assert run_in_image("id -un") == "paytrace"
    command = "touch /app/app/main.py /app/x /app/.venv/x 2>/dev/null || echo refused"
    assert run_in_image(command) == "refused"


def test_image_has_only_what_it_needs() -> None:
    """No settings, tests, package manager or tools for development."""
    assert run_in_image("ls /app/app/main.py") == "/app/app/main.py"
    unwanted = "-name '.env*' -o -name '.git' -o -name 'tests*' -o -name 'scripts' -o -name '*.key'"
    assert run_in_image(f"find /app -path /app/.venv -prune -o \\( {unwanted} \\) -print") == ""
    assert run_in_image("command -v pip uv gcc git || echo none") == "none"
    for name in ("pip", "pytest", "mypy"):
        assert "ModuleNotFoundError" in run_in_image(f"python -c 'import {name}'")


def test_image_has_no_secret_in_settings_or_build_steps() -> None:
    """Everyone who can download the image can read these."""
    details = run_docker("inspect", IMAGE) + run_docker("history", "--no-trunc", IMAGE)
    # Proves that the details were really read.
    assert "alembic.ini" in details
    assert not re.search(r"DATABASE_URL|OWNER_URL|PROXY_SECRET|PASSWORD|TOKEN|APP_ENV", details)


@pytest.mark.parametrize("missing", [*SETTINGS, "encryption"])
def test_container_does_not_start_with_an_unsafe_setting(missing: str) -> None:
    """It stops at once, says which setting is wrong and does not show any value."""
    settings = {name: value for name, value in SETTINGS.items() if name != missing}
    if missing == "encryption":
        settings["DATABASE_URL"] = SETTINGS["DATABASE_URL"].replace("localhost", "db.example.test")
    result = docker("run", "--rm", *pass_on(settings), IMAGE, env=settings)
    assert result.returncode != 0
    reason = "DATABASE_URL needs" if missing == "encryption" else missing
    assert reason.lower() in result.stdout.lower()
    for secret in (APP, PROXY):
        assert secret not in result.stdout


def test_whole_login(client: httpx.Client) -> None:
    """The same calls as the frontend: sign in, open a page, sign out, and be refused."""
    assert client.get("/ready").json() == {"status": "ok"}
    visitor = {"X-PayTrace-Client-IP": "203.0.113.5", "X-PayTrace-Proxy-Secret": PROXY}
    body = {"email": EMAIL, "password": PASSWORD}
    wrong = client.post("/api/v1/auth/login", json={**body, "password": "wrong"}, headers=visitor)
    assert (wrong.status_code, wrong.json()) == (401, {"error": "invalid_credentials"})
    login = client.post("/api/v1/auth/login", json=body, headers=visitor)
    assert login.status_code == 200
    token = {"Authorization": f"Bearer {login.json()['access_token']}"}
    me = client.get("/api/v1/auth/me", headers=token)
    assert me.json() == {"email": EMAIL, "company_name": "Shop A"}
    assert client.post("/api/v1/auth/logout", headers=token).status_code == 204
    refused = client.get("/api/v1/auth/me", headers=token)
    assert (refused.status_code, refused.json()) == (401, {"error": "unauthorized"})


def test_production_reveals_nothing(client: httpx.Client) -> None:
    """No API description, no name of the server, and no private data without a token."""
    for path in ("/docs", "/openapi.json"):
        assert client.get(path).status_code == 404
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401
    assert "server" not in response.headers
    assert response.headers["cache-control"] == "no-store"


def test_log_and_clean_stop(client: httpx.Client, api: str) -> None:
    """Runs last, because it stops the API. The log holds no secret, and nothing was cut off."""
    wrong = "wrong-one"
    client.post("/api/v1/auth/login", json={"email": EMAIL, "password": wrong})
    run_docker("stop", "--time", "15", api)
    log = run_docker("logs", api)
    assert "/api/v1/auth/login" in log
    assert "Application shutdown complete" in log
    for secret in (OWNER, APP, PROXY, PASSWORD, wrong, EMAIL):
        assert secret not in log
