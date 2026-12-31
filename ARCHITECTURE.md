# How the backend works

This guide explains the parts and how they work together. [README.md](README.md) covers setup,
settings and endpoints. [SECURITY.md](SECURITY.md) has the rules and what is not built yet. Details
of a single function are in the comment inside that function.

## The big picture

```
Browser  ->  Next.js server  ->  this API  ->  PostgreSQL
             keeps the token     checks who     checks again which
             in a cookie         you are        rows you may see
```

The browser never talks to this API. So far the API can sign people in and out, and say who they are.

## What happens during a login

`POST /api/v1/auth/login`

1. **Middleware** (`core/middleware.py`) gives the request an id, and limits its size and time.
2. **Schema** (`auth/schemas.py`) checks the JSON. Wrong input ends here with 422.
3. **Route** (`auth/routes.py`) reads the visitor's address, if the frontend proved who it is
   (`core/client_address.py`).
4. **Queue** (`auth/service.py`): four logins run at once and up to 50 wait. More get 503.
5. **Limit**: the attempt is counted for the address and the email. Too many end with 429.
6. **Lookup**: the account is searched by email, in `auth/repository.py`.
7. **Password check** (`core/security.py`) with Argon2id in a separate thread. An unknown email is
   checked against a dummy hash, so it takes as long as a wrong password.
8. **Result**: a failure is written to `audit_logs` and ends with 401. A success stores the hash of
   a new token, writes to `audit_logs` and resets the count, all in one transaction.

## What happens when a private page opens

`GET /api/v1/auth/me`, and later every other private endpoint

1. `get_current_user` in `auth/routes.py` takes the token from the `Authorization` header.
2. The database function `auth_find_session` finds its owner with one query. It returns nothing if
   the token is unknown, expired or cancelled, or if the user or company is switched off. The answer
   is then 401.
3. The endpoint receives a `CurrentUser`. Its `tenant_id` is the only allowed source of the company.

## What happens during a logout

`POST /api/v1/auth/logout` finds the owner of the token in the same way. It then sets `revoked_at` on that
one session, so `auth_find_session` no longer returns it. The endpoint reads no id from the request, so
nobody can sign out someone else.

## How companies are kept apart

| Layer | Where | What it prevents |
| --- | --- | --- |
| Company from the token only | `auth/routes.py` | A user naming another company |
| Filter added to every ORM query | `db/tenancy.py` | A developer forgetting the filter |
| Check before saving | `db/tenancy.py` | Saving a row for another company |
| Row-Level Security | `migrations/` | Raw SQL without a filter |
| Links that include `tenant_id` | `migrations/` | A row pointing to another company's row |
| Company set for one transaction | `db/database.py` | A pooled connection remembering it |
| Safety check at startup | `db/database.py` | Running with a database user that skips these rules |

## Database tables

| Table | One row is | Rights of the API |
| --- | --- | --- |
| `tenants` | A company | None. Read only through the two functions below. |
| `users` | A person in one company | None. Read only through the two functions below. |
| `sessions` | An access token, as a hash | Read, add, and set `revoked_at` |
| `login_attempts` | A counter for one email or address, as a hash | Everything |
| `audit_logs` | A login attempt with a masked email | Add only |

`auth_find_user` and `auth_find_session` run with the owner's rights, because the company is not
known before they answer. Each returns at most one row, for one exact email or token hash.

There are two database users. `paytrace_owner` owns the tables and runs migrations and the admin
script. `paytrace_app` runs the API and has only the rights above.

## Errors and logs

The client gets a short code and never a reason from inside the system. README.md lists the codes.

Each request writes one line: time, request id, method, path, status and duration. An unexpected
error adds a line with its type and the places in the code. To find the cause of a 500, search the
log for the `request_id` in the answer.

Queries, headers, bodies and the texts of errors are never logged, because they can hold passwords,
tokens or personal data.

## Every file

### App

| File | What it does |
| --- | --- |
| `app/__main__.py` | Starts the server with safe options |
| `app/main.py` | Puts settings, database, error handling and endpoints together |
| `app/cli.py` | Admin script: companies, users, sessions |
| `app/core/settings.py` | Reads and checks the environment variables |
| `app/core/middleware.py` | Limits, headers, log line and safe 500 for every request |
| `app/core/errors.py` | The form of every error answer |
| `app/core/security.py` | Argon2id password hashing, creating and hashing tokens |
| `app/core/client_address.py` | The visitor's address, if our frontend sent it |
| `app/db/database.py` | Connection pool, transactions and the safety check |
| `app/db/tenancy.py` | The company filter |
| `app/features/health.py` | `/health` and `/ready` |
| `app/features/auth/routes.py` | The auth endpoints and `get_current_user` |
| `app/features/auth/service.py` | The steps and rules of signing in |
| `app/features/auth/repository.py` | The queries |
| `app/features/auth/models.py` | The tables, as Python classes |
| `app/features/auth/schemas.py` | The JSON |
| `app/features/auth/admin.py` | The work behind the admin script |

### Database, tools and checks

| File | What it does |
| --- | --- |
| `migrations/versions/0001_auth.py` | Tables for signing in, Row-Level Security, rights |
| `migrations/versions/0002_audit_and_address_limit.py` | `audit_logs` and the limit by address |
| `migrations/env.py`, `alembic.ini` | Tell Alembic how to connect |
| `migrations/script.py.mako` | Template for a new migration |
| `docker-compose.yml` | Starts PostgreSQL for development and tests, and the image if you ask for it |
| `Dockerfile`, `.dockerignore` | The production image, and what may go into it |
| `docker/db.Dockerfile` | PostgreSQL that never runs as root |
| `docker/init-db.sh` | Creates the two database users and the two databases |
| `scripts/make_env.py` | Creates `.env` with random secrets |
| `.env.example` | Every setting, without real values |
| `pyproject.toml`, `uv.lock` | Packages and settings of the checking tools |
| `.githooks/pre-commit`, `.githooks/pre-push` | Checks that git runs before a commit and a push |
| `scripts/check_secrets.py` | Finds passwords, keys and tokens before they reach git |
| `scripts/audit-packages.sh` | Fails if a package has a known security problem |
| `scripts/check_sarif.py` | Fails the build if CodeQL found a high risk |
| `scripts/scan-image.sh` | Looks for secrets and known problems in an image |
| `scripts/scan-production.sh` | Scans the image that is live, for the daily check |
| `scripts/check-release.sh` | Decides whether a commit may go live |
| `.github/workflows/checks.yml` | Checks that GitHub runs on every change, and publishing |
| `.github/workflows/release.yml` | The only way to production, by hand and with approval |
| `.github/workflows/monitor.yml` | Daily scan for new problems |
| `.github/dependabot.yml` | Weekly pull requests with newer versions |
| `.github/rulesets/main.json` | Rule that protects `main`. Import it once on GitHub. |
| `.github/trivy/Dockerfile` | Exact version of the image scanner |
| `AGENTS.md`, `CLAUDE.md`, `.claude/agents/` | Instructions for AI tools, and the review agent |

### Tests

| File | What it tests |
| --- | --- |
| `tests/conftest.py` | Nothing. It sets up the database with Shop A and Shop B. |
| `tests/test_login.py` | Right and wrong logins, bad input, the limit by email |
| `tests/test_token.py` | Valid, invalid, expired and cancelled tokens, logout, and creating accounts |
| `tests/test_isolation.py` | That one company cannot reach another's data |
| `tests/test_attacks.py` | Floods, faked addresses, lockouts, slow uploads, the audit log |
| `tests/test_errors_and_logs.py` | That errors and logs reveal nothing, and the production settings |
| `tests/test_security_rules.py` | Rules that new endpoints and tables must follow too |
| `tests/test_frontend_contract.py` | That the answers are what the frontend expects |
| `tests/test_pipeline.py` | That a failed or doubtful build cannot be released |
| `tests/test_secret_check.py` | That the secret scanner finds secrets and does not show them |
| `tests_image/test_image.py` | The production image, with its own database |

## Adding a feature

1. Create `app/features/<name>/` with the same files as `auth/`, and include its router in
   `app/main.py`.
2. Let private tables inherit from `TenantOwned`. In a new migration, add Row-Level Security, the
   `own_company` policy and only the rights that the API needs.
3. Let every private endpoint depend on `get_current_user`, and open the database with
   `tenant_transaction(user.tenant_id)`.
4. Register the endpoint in `tests/test_security_rules.py`. The tests fail until you do.
5. Update the Status section of SECURITY.md and the lists in this file.

## Comments

Every file, class and function has a comment that says what it does. For functions of the app it
also describes the parameters (`Args`), the result (`Returns`) and the errors (`Raises`). Comments
inside the code explain why something is done. `uv run ruff check .` fails if a comment is missing or
lists the wrong parameters.
