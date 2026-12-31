"""Rules that apply to every request, before and after the endpoint runs.

- Refuses a body that is too large
- Stops a request that takes too long
- Adds the headers that keep private answers out of caches
- Turns an unexpected error into a 500 that reveals nothing
- Writes one log line without private data
"""

import asyncio
import logging
import time
import traceback
from uuid import uuid4

from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import error_response

logger = logging.getLogger("paytrace")

# The longest allowed email and password fit in this, even with every character escaped.
MAX_BODY_BYTES = 32 * 1024

# Limit for a whole request, including a slow upload. The frontend gives up after 10 seconds.
MAX_SECONDS = 9


def describe_failure(error: BaseException) -> str:
    """Describes an unexpected error for the log.

    The error's own message is left out, because it can hold user data such as an email.

    Args:
        error: The error that was caught.

    Returns:
        The type of the error and the last 8 places in the code that led to it.
    """
    places = [
        f"{frame.filename}:{frame.lineno} in {frame.name}"
        for frame in traceback.extract_tb(error.__traceback__)[-8:]
    ]
    return f"{type(error).__name__} at " + " > ".join(places)


class RequestMiddleware:
    """Wraps the whole app and applies the rules listed at the top of this file.

    It is written as plain ASGI, the low-level interface between the server and the app. FastAPI's
    simpler kind of middleware gives less control over the body and over unexpected errors.
    """

    def __init__(self, app: ASGIApp) -> None:
        """Stores the app that this middleware wraps.

        Args:
            app: The next layer. FastAPI passes it in.
        """
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handles one request from start to end.

        The log line has a request id, the method, path, status and duration. It never has the
        query, headers or body, because those can hold a token or password.

        Args:
            scope: What the server knows about the request, such as its method and path.
            receive: Delivers the body in parts.
            send: Sends the answer in parts.
        """
        # Startup and shutdown messages pass through unchanged.
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = uuid4().hex
        started_at = time.perf_counter()
        status = 0  # Stays 0 until the answer starts.
        received_bytes = 0

        async def limited_receive() -> Message:
            """Passes on the next part of the body and counts its size.

            Content-Length can be missing or wrong, so the real size is counted too.

            Returns:
                The next message from the server.

            Raises:
                HTTPException: 413 when the body is larger than MAX_BODY_BYTES.
            """
            nonlocal received_bytes
            message = await receive()
            received_bytes += len(message.get("body", b""))
            if received_bytes > MAX_BODY_BYTES:
                raise HTTPException(413)
            return message

        async def send_with_headers(message: Message) -> None:
            """Adds the safe headers to the answer and remembers the status for the log.

            Args:
                message: A part of the answer. Only the first part holds the status and headers.
            """
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = MutableHeaders(scope=message)
                headers["Cache-Control"] = "no-store"
                headers["X-Content-Type-Options"] = "nosniff"
            await send(message)

        try:
            # A body that is announced as too large is refused before reading any of it.
            length = Headers(scope=scope).get("content-length", "")
            if length.isdecimal() and int(length[:20]) > MAX_BODY_BYTES:
                response = error_response(413, "request_too_large")
                await response(scope, receive, send_with_headers)
            else:
                async with asyncio.timeout(MAX_SECONDS):
                    await self.app(scope, limited_receive, send_with_headers)
        except Exception as error:
            logger.error("%s Unexpected error: %s", request_id, describe_failure(error))
            # If the answer has already started, it is too late to send another one.
            if status == 0:
                failure = {"error": "internal_error", "request_id": request_id}
                response = JSONResponse(failure, 500)
                await response(scope, receive, send_with_headers)
        finally:
            # %r keeps a line break in the path from faking a second log line.
            logger.info(
                "%s %s %r %d %.0fms",
                request_id,
                scope["method"],
                scope["path"],
                status,
                (time.perf_counter() - started_at) * 1000,
            )
