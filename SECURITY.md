# Security and reliability rules

PayTrace is multi-tenant and handles private payment data. One company must never see another
company's data. Never weaken a rule or a security test without asking the project owner first.

## Login

- Hash passwords with Argon2id, outside the async event loop
- Tokens last 15 minutes. Fix the allowed algorithm and check signature, expiry, issuer and
  audience
- Same response and similar timing for unknown email and wrong password
- Limit login attempts by email and by IP. Trust a forwarded IP only from our own frontend server

## Company isolation

- Take tenant_id only from the verified token, never from the request or LLM
- Every data function requires a tenant and filters by it
- Use composite foreign keys so rows cannot point to another company
- Another company's record returns 404
- Jobs, caches, document search and logs keep the same isolation

## Databases

- Use query parameters for all values. Allow table and column names only from the validated mapping,
  and quote them safely
- Client database accounts have SELECT on approved tables only. Test that writes are refused
- Set connection timeouts, statement timeouts, row limits and small pools
- The app's own database account cannot change tables. Migrations use a separate account

## API

- Validate all input with Pydantic, reject unknown fields and limit sizes
- Use response models so private fields are never returned
- Paginate every list and rate-limit costly endpoints
- Return a safe error with a request ID. No stack traces, SQL or addresses
- Turn off /docs and debug mode in production
- No CORS, because browsers never call this API directly

## Outside connections

- Call only configured gateway and LLM addresses, with timeouts
- If users can ever enter a host, block private, loopback, link-local and cloud metadata addresses,
  connect to the exact address checked, and refuse redirects

## AI

- The LLM gets only masked, approved fields and never credentials
- Treat database text, documents and LLM output as untrusted data
- Tools are read-only. The server sets the tenant. No SQL tool
- Validate the output structure and reject IDs not in the evidence
- Limit steps, tokens, time and cost. Fall back to a rules-only report

## Reliability

- Every network and database call has a timeout
- Retry only temporary failures, with a limit, increasing waits and jitter
- Creating an investigation is idempotent per company
- Jobs use locks that expire. A worker that lost its lock cannot save results
- Do not hold a database transaction open during a gateway or LLM call
- One client's broken database must not stop other clients
- Workers shut down cleanly. Provide /health and /ready without private detail
- Test migrations on a copy, and test restoring a backup

## Secrets and logs

- No secrets in code, git, images or logs. Refuse to start if one is missing
- Mask emails, phone numbers and tokens before logging or saving
- Record logins, investigations and mapping changes in audit_logs
- Commit a lockfile and run containers as a non-root user

## Status

This section is a record, not a rule. Update it when code or a test changes. It shows what exists;
a rule that is not met yet still applies.

### Built

| Area | Enforced in | Checked by |
| --- | --- | --- |
| Argon2id outside the event loop, same answer for unknown emails | `app/core/security.py`, `app/features/auth/service.py` | `test_login.py` |
| Tokens refused when expired, cancelled, changed or invented | `migrations/versions/0001_auth.py` (`auth_find_session`) | `test_token.py`, `test_security_rules.py` |
| Logout cancels the token at once, and only that token | `app/features/auth/` | `test_token.py` |
| Login limit by email and by address, and a limited queue | `app/features/auth/service.py` | `test_login.py`, `test_attacks.py` |
| Address trusted only with the frontend's secret | `app/core/client_address.py` | `test_attacks.py` |
| Logins in `audit_logs` with masked emails. The API can only add rows | `app/features/auth/`, `migrations/` | `test_attacks.py`, `test_isolation.py` |
| Company filter, Row-Level Security, composite foreign keys | `app/db/`, `migrations/` | `test_isolation.py`, `test_security_rules.py` |
| Limited database account, checked at startup | `docker/init-db.sh`, `app/db/database.py` | `test_isolation.py` |
| Unknown fields refused | `app/features/auth/schemas.py` | `test_isolation.py`, `test_attacks.py` |
| Query parameters for all values | `app/features/auth/repository.py` | `test_security_rules.py`, Semgrep |
| Time limits for each query and each request | `app/db/database.py`, `app/core/middleware.py` | `test_security_rules.py`, `test_attacks.py` |
| `/health` and `/ready` | `app/features/health.py` | `test_errors_and_logs.py` |
| Production needs an encrypted database connection and the frontend's secret | `app/core/settings.py` | `test_errors_and_logs.py` |
| Database container without root or `gosu` | `docker/db.Dockerfile` | Container scan |
| Production image: not root, cannot change its code, no secrets, no pip | `Dockerfile`, `.dockerignore` | `tests_image/`, `scripts/scan-image.sh` |
| Only tested, approved builds go live | `gate` in `checks.yml`, `release.yml`, `scripts/check-release.sh` | `test_pipeline.py` |
| Secrets in git, and packages | `.githooks/`, `scripts/check_secrets.py`, `scripts/audit-packages.sh` | `test_secret_check.py`, `checks.yml` |
| Mistakes in our own code | CodeQL, Semgrep, ruff | `checks.yml`, `scripts/check_sarif.py` |
| Size limits, safe errors, no docs in production, no CORS | `app/core/` | `test_errors_and_logs.py`, `test_login.py` |
| Every endpoint needs a token, except those listed as public | `app/features/auth/routes.py` | `test_security_rules.py` |

### Built, but a rule is not met yet

| Rule | Now |
| --- | --- |
| Tokens last 15 minutes | 8 hours by default |
| Fixed algorithm, signature, issuer and audience | Tokens are random text looked up in the database, not signed JWTs, so they have none of these |
| Limit login attempts by IP | The frontend now sends the visitor's address. It works only if both have the same `FRONTEND_PROXY_SECRET`, and only behind exactly one load balancer |
| Request ID in errors | Only in a 500. Other errors stay identical, so they reveal nothing. Every log line has an ID |

### NOT BUILT YET

These have no code, so they have no tests. Add the test together with the feature.

| Part | Tests it needs |
| --- | --- |
| Endpoints that take an ID, such as orders and reports | Shop B gets 404. `test_security_rules.py` fails until each new one is registered there |
| Client database connections and mappings | Writes are refused, injection text in mappings does nothing, one broken database does not stop others |
| Investigations | Two requests with the same key create one job |
| Python worker | Killing it loses nothing, and the old worker cannot overwrite the new result |
| Payment gateway | Slow and failed calls end safely |
| LLM and reports | Slow and failed calls end safely, hidden instructions and invented IDs never become facts |
| Document search and caches | Results stay inside one company |
| Debug and mock settings | None exist. If one is added, production must refuse to start with it on |
| Worker container image | Run as non-root, no secrets inside |
| Backups | Restoring one works |
