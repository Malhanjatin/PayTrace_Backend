"""Defines what an error looks like to the client.

Every error answer is {"error": "<short code>"}. Only a 500 also has a request_id. Texts of
exceptions never reach the client, because they can contain SQL, addresses or user input.

Expected refusals are raised as ApiError. Unexpected errors are caught in middleware.py.
"""

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

# Codes for errors that FastAPI itself raises, such as an unknown path.
_STATUS_CODES = {
    400: "bad_request",
    404: "not_found",
    405: "method_not_allowed",
    413: "request_too_large",
}


class ApiError(Exception):
    """An expected refusal, such as a wrong password. It is not logged as a failure.

    Raise it anywhere while a request is handled. The handler below turns it into the answer.

    Attributes:
        status: The HTTP status.
        code: The short code for the client, such as "invalid_credentials".
        headers: Extra headers for the answer, or None.
    """

    def __init__(self, status: int, code: str, headers: dict[str, str] | None = None) -> None:
        """Stores what the answer will contain.

        Args:
            status: The HTTP status, such as 401.
            code: A short fixed code. Never put user input or internal details in it.
            headers: Extra headers for the answer, if any.
        """
        super().__init__(code)
        self.status = status
        self.code = code
        self.headers = headers


def unauthorized() -> ApiError:
    """Creates the one answer for a token that is missing, invalid, expired or cancelled.

    All four look the same, so nobody can learn whether a token ever existed.

    Returns:
        A 401 error to raise. HTTP requires the WWW-Authenticate header with a 401.
    """
    return ApiError(401, "unauthorized", {"WWW-Authenticate": "Bearer"})


def error_response(status: int, code: str, headers: dict[str, str] | None = None) -> JSONResponse:
    """Builds an error answer.

    Args:
        status: The HTTP status.
        code: The short code for the client.
        headers: Extra headers for the answer, if any.

    Returns:
        The answer with the body {"error": code}.
    """
    return JSONResponse({"error": code}, status, headers)


async def _on_api_error(_: Request, error: Exception) -> JSONResponse:
    """Turns an ApiError into its answer.

    Args:
        _: The request, which is not needed.
        error: Always an ApiError. FastAPI's types only promise an Exception.

    Returns:
        The answer that the ApiError describes.
    """
    assert isinstance(error, ApiError)  # noqa: S101 - tells mypy the type
    return error_response(error.status, error.code, error.headers)


async def _on_http_error(_: Request, error: Exception) -> JSONResponse:
    """Turns an error of FastAPI itself, such as an unknown path, into a short code.

    Args:
        _: The request, which is not needed.
        error: Always an HTTPException. Its text is left out.

    Returns:
        The same status with a code from _STATUS_CODES, or "request_failed" for any other status.
    """
    assert isinstance(error, HTTPException)  # noqa: S101 - tells mypy the type
    code = _STATUS_CODES.get(error.status_code, "request_failed")
    return error_response(error.status_code, code, dict(error.headers or {}))


async def _on_invalid_input(_: Request, __: Exception) -> JSONResponse:
    """Answers 422 when the JSON does not match its schema.

    The details are hidden, because FastAPI's normal answer repeats the input with the password.

    Args:
        _: The request, which is not needed.
        __: The error with the details, which is ignored on purpose.

    Returns:
        The answer {"error": "invalid_request"}.
    """
    return error_response(422, "invalid_request")


def add_error_handlers(app: FastAPI) -> None:
    """Tells FastAPI to use the three handlers above. Called once by create_app.

    Args:
        app: The app to change.
    """
    app.add_exception_handler(ApiError, _on_api_error)
    app.add_exception_handler(HTTPException, _on_http_error)
    app.add_exception_handler(RequestValidationError, _on_invalid_input)
