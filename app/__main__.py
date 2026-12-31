"""Starts the API with safe server options.

    uv run python -m app
    uv run python -m app --port 8010 --reload

Use this instead of calling uvicorn directly, because the options below matter for security.
"""

import argparse

import uvicorn


def main() -> None:
    """Reads the options from the command line and runs the server until it is stopped.

    It listens only on this machine unless --host says otherwise.
    """
    parser = argparse.ArgumentParser(prog="python -m app")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8010)
    parser.add_argument("--reload", action="store_true", help="restart when the code changes")
    options = parser.parse_args()
    uvicorn.run(
        "app.main:create_app",
        factory=True,  # create_app is a function that builds the app, and not the app itself.
        host=options.host,
        port=options.port,
        reload=options.reload,
        access_log=False,  # Uvicorn would log query strings. RequestMiddleware logs without them.
        server_header=False,  # Does not tell attackers which server this is.
        proxy_headers=False,  # Never trust X-Forwarded-For. See client_address.py.
        limit_concurrency=200,  # More connections than this get a 503 at once.
        timeout_graceful_shutdown=10,  # Lets running requests finish.
    )


if __name__ == "__main__":
    main()
