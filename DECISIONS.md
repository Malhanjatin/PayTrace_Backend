# Backend decisions

Why the PayTrace backend is built the way it is. [ARCHITECTURE.md](ARCHITECTURE.md) explains how it works.
When a decision changes, update its entry here and say why.

## Login

### 1. Tokens are random text, not JWTs

A token means nothing by itself, so there is no signature to get wrong. It is looked up in the database on
every request, which lets logout or an administrator cancel it at once. The cost is one query per request.
Only its hash is stored, so a copy of the database opens nothing.

### 2. Logout cancels one token

`POST /api/v1/auth/logout` cancels the token that was sent. The user stays signed in on other devices. To
sign someone out everywhere, use `cancel-sessions` in the admin script. A token that is already cancelled
gets 401, like any invalid one, so the answer does not reveal that it once worked.

### 3. Logins are limited by email and by address

A limit by email alone lets someone try one password on many accounts. A limit by address alone would block
everyone at once, because all requests come from the frontend server. The frontend therefore sends the
visitor's address, with a secret that proves where it comes from.

### 4. Password checks wait in a queue

Argon2id uses a lot of memory on purpose. Four checks run at once and up to 50 wait. Without this, a flood
of logins used every database connection, and signed-in users could not open a page.

## Company isolation

### 5. The company filter exists twice

The app adds it to every query, and PostgreSQL checks again with Row-Level Security. One forgotten filter
or one mistake in a rule is then not enough to show another company's data.

### 6. The API's database user is weak

It cannot change tables, read password hashes or skip Row-Level Security. Migrations use another user, and
the API refuses to start with too many rights.

## Tests and tools

### 7. Tests use a real PostgreSQL

Row-Level Security and rights exist only there. A test with a fake database would prove nothing about them.

### 8. The frontend's expectations are tested here too

The frontend's tests use a made-up copy of this API. `tests/test_frontend_contract.py` checks that the real
one answers in the same way, so a change here that would break the login page fails here first.

### 9. Git hooks stop secrets, without an extra tool

A pushed key is leaked at once. The hooks in `.githooks/` check every commit and push with the same rules as
the frontend. A push checks each new commit and not only the final files, because a deleted secret can still
be read in the history. Hooks can be skipped, so GitHub runs the same check again, and gitleaks as a second
opinion.

### 10. One image is built, tested and published

GitHub builds the image once, tests it, scans it, and publishes that same file. Building again could give
something that was never tested. The image also contains the migrations, so the tables always fit the code.

### 11. Migrations do not run when the API starts

The API would need the owner's password for that. Two servers starting together could also run them twice.

### 12. Publishing is automatic, going live is not

Only `release.yml` changes what is live. It starts by hand, checks the test results, the signature and the
approval rule again, and treats a missing answer as "no". Images are compared by digest, because a name such
as `main` can be moved.

## Still open

- Orders, reports, webhooks and the AI explanation. The payment gateway is not chosen yet.
- How long a token lasts. It is 8 hours now, and SECURITY.md says 15 minutes.
- The hosting. DEPLOYMENT.md lists what it needs.
