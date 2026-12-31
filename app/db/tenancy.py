"""Company isolation inside the app.

This file adds the company filter to queries, so a developer cannot forget it. PostgreSQL checks
again with Row-Level Security. Raw SQL text is not filtered here, only by PostgreSQL.
"""

from typing import Any
from uuid import UUID

from sqlalchemy import ForeignKey, event
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    ORMExecuteState,
    Session,
    mapped_column,
    with_loader_criteria,
)

# Name under which a session remembers its company. Database.transaction sets it.
TENANT_KEY = "tenant_id"


class Base(DeclarativeBase):
    """Parent of every table. SQLAlchemy uses it to know all tables, also for "alembic check"."""


class TenantOwned:
    """Parent of every private table. It adds tenant_id and switches the company filter on."""

    # The company that owns the row.
    tenant_id: Mapped[UUID] = mapped_column(ForeignKey("tenants.id"))


class TenantSession(Session):
    """A database session that uses the two functions below. Database creates only this kind."""


class MissingTenantError(RuntimeError):
    """Code used private data without a company, or with the wrong one. This is always a bug."""


@event.listens_for(TenantSession, "do_orm_execute")
def _filter_by_tenant(state: ORMExecuteState) -> None:
    """Adds "tenant_id = <current company>" to each query.

    SQLAlchemy calls it before the query runs.

    Args:
        state: The query that is about to run, and its session.

    Raises:
        MissingTenantError: The query uses a private table, but no company is set.
    """
    tenant_id = state.session.info.get(TENANT_KEY)
    if tenant_id is not None:
        state.statement = state.statement.options(
            with_loader_criteria(
                TenantOwned, lambda table: table.tenant_id == tenant_id, include_aliases=True
            )
        )
    elif any(issubclass(mapper.class_, TenantOwned) for mapper in state.all_mappers):
        raise MissingTenantError("A private table was used without a company.")


@event.listens_for(TenantSession, "before_flush")
def _check_written_rows(session: Session, *_: Any) -> None:
    """Checks new, changed and deleted rows. SQLAlchemy calls it before saving them.

    Args:
        session: The session with the rows.
        *_: More values from SQLAlchemy, which are not needed.

    Raises:
        MissingTenantError: A row belongs to another company than the session.
    """
    for row in {*session.new, *session.dirty, *session.deleted}:
        if isinstance(row, TenantOwned) and row.tenant_id != session.info.get(TENANT_KEY):
            raise MissingTenantError("A row belongs to another company.")
