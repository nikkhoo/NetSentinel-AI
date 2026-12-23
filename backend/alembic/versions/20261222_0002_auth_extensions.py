"""auth extensions: must_change_password, case-insensitive usernames, refresh-token chain and user agent

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-22

DECISIONS.md D-030. Existing usernames are **never rewritten or merged**: if two usernames collide when
lower-cased, the upgrade stops with an error and an operator must resolve the collision by hand.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

USER_AGENT_MAX_LENGTH = 1024


def _assert_no_username_collisions() -> None:
    rows = (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT lower(username) AS name, count(*) AS n FROM users "
                "GROUP BY lower(username) HAVING count(*) > 1 ORDER BY 1 LIMIT 20"
            )
        )
        .all()
    )
    if rows:
        listed = ", ".join(f"{r.name!r} ({r.n} accounts)" for r in rows)
        raise RuntimeError(
            "Migration 0002 cannot create a case-insensitive unique index on users.username: "
            f"these usernames collide when lower-cased: {listed}. Nothing was changed. Resolve the "
            "collisions manually (rename or remove accounts deliberately), then run the migration again."
        )


def upgrade() -> None:
    _assert_no_username_collisions()

    op.add_column(
        "users",
        sa.Column("must_change_password", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.create_index("uq_users_username_lower", "users", [sa.text("lower(username)")], unique=True)

    op.add_column("refresh_tokens", sa.Column("replaced_by", postgresql.UUID(as_uuid=True), nullable=True))
    op.add_column("refresh_tokens", sa.Column("user_agent", sa.Text(), nullable=True))
    op.create_foreign_key(
        "fk_refresh_tokens_replaced_by_refresh_tokens",
        "refresh_tokens",
        "refresh_tokens",
        ["replaced_by"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_refresh_tokens_replaced_by", "refresh_tokens", ["replaced_by"])
    op.create_check_constraint(
        "ck_refresh_tokens_user_agent_max_length",
        "refresh_tokens",
        f"user_agent IS NULL OR char_length(user_agent) <= {USER_AGENT_MAX_LENGTH}",
    )


def downgrade() -> None:
    op.drop_constraint("ck_refresh_tokens_user_agent_max_length", "refresh_tokens", type_="check")
    op.drop_index("ix_refresh_tokens_replaced_by", table_name="refresh_tokens")
    op.drop_constraint("fk_refresh_tokens_replaced_by_refresh_tokens", "refresh_tokens", type_="foreignkey")
    op.drop_column("refresh_tokens", "user_agent")
    op.drop_column("refresh_tokens", "replaced_by")
    op.drop_index("uq_users_username_lower", table_name="users")
    op.drop_column("users", "must_change_password")
