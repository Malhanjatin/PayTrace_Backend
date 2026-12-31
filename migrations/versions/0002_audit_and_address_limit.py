"""Migration 2: the audit log, and login limits that also count per visitor's address.

Never change this file after it has run somewhere. Add a new one.
"""

from alembic import op

# Alembic runs migrations in the order that these two values describe.
revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

# paytrace_app may only add to audit_logs, so a break-in through the API cannot read or erase it.
# An attempt with an unknown email has no company. It is only accepted when no company is set.
UPGRADE = """
ALTER TABLE login_attempts RENAME COLUMN email_hash TO key_hash;

CREATE TABLE audit_logs (
    id uuid PRIMARY KEY,
    tenant_id uuid REFERENCES tenants (id),
    user_id uuid,
    event text NOT NULL,
    masked_email text NOT NULL,
    address text,
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id)
);
CREATE INDEX ix_audit_logs_tenant_id_created_at ON audit_logs (tenant_id, created_at);

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_company ON audit_logs
    USING (tenant_id = (SELECT public.current_tenant_id()))
    WITH CHECK (tenant_id IS NOT DISTINCT FROM (SELECT public.current_tenant_id()));
GRANT INSERT ON audit_logs TO paytrace_app;
"""

DOWNGRADE = """
DROP TABLE audit_logs;
ALTER TABLE login_attempts RENAME COLUMN key_hash TO email_hash;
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
    """Creates audit_logs and renames the key column of login_attempts, which now fits both keys."""
    _run(UPGRADE)


def downgrade() -> None:
    """Undoes the change. This deletes the audit log."""
    _run(DOWNGRADE)
