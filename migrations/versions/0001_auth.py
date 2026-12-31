"""Migration 1: companies, users, sessions and login attempts.

It also creates the Row-Level Security rules, the two lookup functions for signing in, and the
rights of paytrace_app. Never change this file after it has run somewhere. Add a new one.
"""

from alembic import op

# Alembic runs migrations in the order that these two values describe.
revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

# tenants         companies
# users           people, each in one company
# sessions        access tokens, as hashes
# login_attempts  counters for the login limit, without a company
#
# paytrace_app is created by docker/init-db.sh. It gets only the rights the API uses.
# An empty or missing app.tenant_id becomes NULL, which matches no row.
UPGRADE = """
CREATE TABLE tenants (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    email text NOT NULL UNIQUE,
    password_hash text NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);

CREATE TABLE sessions (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    user_id uuid NOT NULL,
    token_hash bytea NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_sessions_user_id ON sessions (user_id);

CREATE TABLE login_attempts (
    email_hash bytea PRIMARY KEY,
    attempt_count integer NOT NULL,
    window_started_at timestamptz NOT NULL
);
CREATE INDEX ix_login_attempts_window_started_at ON login_attempts (window_started_at);

CREATE FUNCTION current_tenant_id() RETURNS uuid
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $$ SELECT nullif(current_setting('app.tenant_id', true), '')::uuid $$;

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_company ON tenants USING (id = (SELECT public.current_tenant_id()));
CREATE POLICY own_company ON users USING (tenant_id = (SELECT public.current_tenant_id()));
CREATE POLICY own_company ON sessions USING (tenant_id = (SELECT public.current_tenant_id()));

-- These two functions run as the owner, because the company is not known before they answer.
-- Each returns at most one row, and only for an exact email or token hash.
CREATE FUNCTION auth_find_user(wanted_email text)
RETURNS TABLE (user_id uuid, tenant_id uuid, password_hash text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT u.id, u.tenant_id, u.password_hash
    FROM public.users u JOIN public.tenants t ON t.id = u.tenant_id
    WHERE u.email = wanted_email AND u.is_active AND t.is_active
$$;

CREATE FUNCTION auth_find_session(wanted_hash bytea)
RETURNS TABLE (session_id uuid, user_id uuid, tenant_id uuid, email text, company_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT s.id, u.id, t.id, u.email, t.name
    FROM public.sessions s
    JOIN public.users u ON u.id = s.user_id AND u.tenant_id = s.tenant_id
    JOIN public.tenants t ON t.id = s.tenant_id
    WHERE s.token_hash = wanted_hash AND s.revoked_at IS NULL AND s.expires_at > now()
      AND u.is_active AND t.is_active
$$;

REVOKE ALL ON FUNCTION auth_find_user(text), auth_find_session(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_find_user(text), auth_find_session(bytea) TO paytrace_app;
GRANT USAGE ON SCHEMA public TO paytrace_app;
GRANT SELECT, INSERT ON sessions TO paytrace_app;
GRANT UPDATE (revoked_at) ON sessions TO paytrace_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON login_attempts TO paytrace_app;
"""

DOWNGRADE = """
DROP FUNCTION auth_find_session(bytea);
DROP FUNCTION auth_find_user(text);
DROP TABLE login_attempts;
DROP TABLE sessions;
DROP TABLE users;
DROP TABLE tenants;
DROP FUNCTION current_tenant_id();
"""


def _run(script: str) -> None:
    """Runs a script, because the driver accepts only one statement at a time.

    Args:
        script: SQL statements. Each one ends with ";" at the end of a line.
    """
    for statement in script.split(";\n"):
        if statement.strip():
            op.execute(statement)


def upgrade() -> None:
    """Creates the tables, the Row-Level Security rules and the rights of the API's user."""
    _run(UPGRADE)


def downgrade() -> None:
    """Removes everything again, including all data."""
    _run(DOWNGRADE)
