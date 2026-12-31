"""${message}"""

import sqlalchemy as sa
from alembic import op

revision = ${repr(up_revision)}
down_revision = ${repr(down_revision)}
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Applies the change. A table with tenant_id also needs Row-Level Security and grants."""
    ${upgrades if upgrades else "pass"}


def downgrade() -> None:
    """Undoes the change."""
    ${downgrades if downgrades else "pass"}
