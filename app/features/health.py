"""Tells the hosting platform whether this server works.

Both endpoints work without a token, so they say nothing about versions, addresses or errors.
"""

from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel

from app.core.errors import ApiError
from app.db.database import Database

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    """The only possible success answer: {"status": "ok"}."""

    status: Literal["ok"] = "ok"


@router.get("/health")
async def health() -> HealthResponse:
    """Says that the program runs.

    It does not ask the database. Otherwise the platform would restart a healthy program each time
    the database has a problem.

    Returns:
        Always {"status": "ok"}.
    """
    return HealthResponse()


@router.get("/ready")
async def ready(request: Request) -> HealthResponse:
    """Says whether the program can also reach the database, and so may receive requests.

    Args:
        request: Gives access to the database of the app.

    Returns:
        {"status": "ok"} if the database answers.

    Raises:
        ApiError: 503 "not_ready" if it does not.
    """
    database: Database = request.app.state.database
    if not await database.is_reachable():
        raise ApiError(503, "not_ready")
    return HealthResponse()
