"""Puts all parts together into one app.

Start it with: uv run python -m app
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.core.errors import add_error_handlers
from app.core.middleware import RequestMiddleware
from app.core.settings import Settings
from app.db.database import Database
from app.features.auth.routes import router as auth_router
from app.features.auth.service import AuthService
from app.features.health import router as health_router

logger = logging.getLogger("paytrace")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Creates the app with its settings, database, error handling and endpoints.

    Nothing happens when this file is imported, so tests can create an app with their own settings.

    Args:
        settings: Settings to use. Without them they are read from the environment, and a missing or
            wrong one stops the program.

    Returns:
        The app. It connects to the database when the server starts it.
    """
    settings = settings or Settings()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # In debug mode SQLAlchemy logs whole rows, and those include password hashes.
    logging.getLogger("sqlalchemy").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
    if settings.frontend_proxy_secret is None:
        logger.warning("FRONTEND_PROXY_SECRET is not set. Logins are not limited by address.")
    database = Database(settings.database_url.get_secret_value())

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        """Runs once around the life of the server.

        Before the first request it checks that the database is safe. At the end it closes the
        connections.

        Args:
            _: The app, which is not needed.

        Yields:
            Nothing. The server handles requests during this time.
        """
        try:
            await database.check_safety()
            yield
        finally:
            await database.close()

    is_production = settings.app_env == "production"
    app = FastAPI(
        title="PayTrace",
        lifespan=lifespan,
        redirect_slashes=False,  # The frontend refuses every redirect.
        docs_url=None if is_production else "/docs",
        redoc_url=None,
        openapi_url=None if is_production else "/openapi.json",
    )
    # Endpoints find these through request.app.state.
    app.state.settings = settings
    app.state.database = database
    app.state.auth = AuthService(database, settings)
    app.add_middleware(RequestMiddleware)
    add_error_handlers(app)
    app.include_router(health_router)
    app.include_router(auth_router)
    return app
