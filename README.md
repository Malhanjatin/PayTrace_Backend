# PayTrace backend

FastAPI service that helps companies find out why a paid order is stuck. The Next.js frontend is
the only client. Browsers never call this service, so CORS is off.

Signing in and out works. Orders, reports and webhooks are not built yet.

- [ARCHITECTURE.md](ARCHITECTURE.md) explains how the parts work together, and what each file does.
- [DECISIONS.md](DECISIONS.md) explains why the backend is built this way.
- [SECURITY.md](SECURITY.md) holds the security rules and how each is checked.
- [DEPLOYMENT.md](DEPLOYMENT.md) explains Docker, the checks on GitHub and publishing.

## Setup

You need [uv](https://docs.astral.sh/uv/) and Docker.

```sh
uv sync                               # install packages
git config core.hooksPath .githooks   # turn on the checks before each commit and push
uv run python -m scripts.make_env     # create .env with random secrets
docker compose up -d --wait           # start PostgreSQL on port 5434
uv run alembic upgrade head           # create the tables
uv run python -m app --reload         # start the API on http://localhost:8010
```

In the frontend's `.env.local`, set these values and restart it:

```sh
API_URL=http://localhost:8010
MOCK_AUTH=false
FRONTEND_PROXY_SECRET=<the value from .env in this project>
```

## Test accounts

There is no sign up. An administrator creates accounts:

```sh
uv run python -m app.cli create-company "Shop A"
uv run python -m app.cli create-user --company-id <id from above> --email ana@shop-a.test
uv run python -m app.cli cancel-sessions --email ana@shop-a.test   # signs the user out everywhere
uv run python -m app.cli delete-old-sessions                       # deletes sessions expired for 30 days
```

`create-user` asks for the password, which needs at least 12 characters.

## Settings

Set these as environment variables, or in `.env` during development. The API stops at startup if a
required one is missing.

| Name | Required | Meaning |
| --- | --- | --- |
| `APP_ENV` | yes | `development` or `production`. Production turns off `/docs` and `/openapi.json`. |
| `DATABASE_URL` | yes | Database address for the API, with the user `paytrace_app`. In production a remote database needs `?ssl=verify-full` or `?ssl=require`. |
| `DATABASE_OWNER_URL` | migrations and admin script | Address with the user `paytrace_owner`. Do not give it to the API in production. |
| `FRONTEND_PROXY_SECRET` | in production | At least 32 characters. Proves that the visitor's address comes from our frontend. |
| `TOKEN_LIFETIME_SECONDS` | no | Default 28800 (8 hours), at most 24 hours |
| `LOGIN_MAX_ATTEMPTS` | no | Attempts per email in one window. Default 5. |
| `LOGIN_MAX_ATTEMPTS_PER_ADDRESS` | no | Attempts per visitor address in one window. Default 50, because an office can share one address. |
| `LOGIN_WINDOW_SECONDS` | no | Default 900 (15 minutes) |

`TEST_DATABASE_URL` and `TEST_DATABASE_OWNER_URL` are for tests. The remaining values in
`.env.example` are for Docker Compose.

## Endpoints

| Endpoint | Success | Errors |
| --- | --- | --- |
| `POST /api/v1/auth/login` | `{ "access_token", "expires_in" }` | 401 `invalid_credentials`, 422 `invalid_request`, 429 `too_many_attempts`, 503 `busy` |
| `GET /api/v1/auth/me` | `{ "email", "company_name" }` | 401 `unauthorized` |
| `POST /api/v1/auth/logout` | 204 without a body. The token stops working at once. | 401 `unauthorized` |
| `GET /health` | `{ "status": "ok" }` if the program runs | |
| `GET /ready` | `{ "status": "ok" }` if the database answers too | 503 `not_ready` |

Every error is `{ "error": "<code>" }`. Any endpoint can also answer 404 `not_found`, 405
`method_not_allowed`, 413 `request_too_large` or 500 `internal_error`. A 500 also has a
`request_id`, which finds its line in the log. The log shows the type of error and the code lines,
but not its message, because that could hold private data.

## The visitor's address

The API sees only the frontend server, so the frontend has to say who the visitor is. It must send
two headers with `POST /api/v1/auth/login`, from server code only:

| Header | Value |
| --- | --- |
| `X-PayTrace-Client-IP` | The visitor's address, as reported by your own load balancer |
| `X-PayTrace-Proxy-Secret` | The same value as `FRONTEND_PROXY_SECRET` |

Without them, logins are limited by email only. `X-Forwarded-For` is always ignored, because anyone
can write it.

## How companies are kept apart

1. The company comes only from the token, in `get_current_user`.
2. `Database.tenant_transaction` sets the company for one transaction. PostgreSQL forgets it
   afterwards, so a pooled connection cannot pass it on.
3. `app/db/tenancy.py` adds the company filter to every query on a private table.
4. Row-Level Security in PostgreSQL checks again. Without a company, no rows are visible.
5. The API refuses to start if its database user could bypass this, or if a table with a
   `tenant_id` has no Row-Level Security.

The company is unknown until an email or token is looked up. Two database functions,
`auth_find_user` and `auth_find_session`, do only that, for one exact value.

**Adding a private table:** inherit from `TenantOwned`. In the migration, enable Row-Level Security,
add the `own_company` policy and grant `paytrace_app` only the rights it needs.

## Checks

```sh
uv run mypy && uv run ruff check . && uv run ruff format --check . && uv run pytest
```

The tests empty the database `paytrace_test` and never touch `paytrace`. After changing the Dockerfile,
the packages or a top-level folder, also test the image:

```sh
docker build -t paytrace-backend . && uv run pytest tests_image
```

`uv run python -m scripts.check_secrets` looks for secrets in all files and the whole history. The git
hooks run it before every commit and push, with these checks:

| When | What is checked |
| --- | --- |
| `git commit` | Secrets in the changes, then code rules |
| `git push` | Secrets in every new commit, known security problems in packages, then types |

- **Real secrets** go in `.env`, which git ignores.
- **A secret that was already pushed is leaked**, even if you delete it. Make a new one and cancel the old
  one first.
- **A false alarm:** add `gitleaks:allow` in a comment on that line. Use it only for made-up values, and
  never use `git commit --no-verify`.

GitHub runs all of this on every push, plus CodeQL, Semgrep and a scan of the image.

## Known limits

- The limit by address works only when both projects have the same `FRONTEND_PROXY_SECRET`. Even then,
  anyone who knows an email can block its login for up to 15 minutes.
- Only the frontend server may reach this API's port. Anyone else who can open 200 connections and
  leave them idle blocks everyone, so put a firewall or a proxy with time limits in front.
- The frontend's logout removes its cookie but does not call `/api/v1/auth/logout` yet, so the token
  stays valid until it expires.
- `delete-old-sessions` has to be scheduled. `audit_logs` is never cleaned up, so decide how long to
  keep it.
- In production, use HTTPS in front of the API.
