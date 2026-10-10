"""Add validated categories, idempotency keys, and structured log fields."""

import sqlalchemy as sa
from alembic import op

revision = "0005_security_log_ingestion"
down_revision = "0004_user_token_version"
branch_labels = None
depends_on = None


def upgrade() -> None:
    category_type = sa.Enum(
        "authentication",
        "firewall",
        "system",
        "application",
        name="log_category",
    )
    op.add_column(
        "logs",
        sa.Column("event_id", sa.String(128, collation="utf8mb4_bin"), nullable=True),
    )
    op.add_column(
        "logs",
        sa.Column("category", category_type, nullable=False, server_default="system"),
    )
    op.add_column("logs", sa.Column("source_port", sa.Integer(), nullable=True))
    op.add_column("logs", sa.Column("message", sa.Text(), nullable=True))
    op.add_column("logs", sa.Column("event_metadata", sa.JSON(), nullable=True))
    op.execute(
        "UPDATE logs SET event_type = 'legacy_unknown' "
        "WHERE event_type IS NULL OR TRIM(event_type) = ''"
    )
    op.alter_column(
        "logs",
        "event_type",
        existing_type=sa.String(length=100),
        nullable=False,
    )
    op.create_unique_constraint("uq_logs_event_id", "logs", ["event_id"])
    op.create_index("ix_logs_category", "logs", ["category"])


def downgrade() -> None:
    op.drop_index("ix_logs_category", table_name="logs")
    op.drop_constraint("uq_logs_event_id", "logs", type_="unique")
    op.alter_column(
        "logs",
        "event_type",
        existing_type=sa.String(length=100),
        nullable=True,
    )
    op.drop_column("logs", "event_metadata")
    op.drop_column("logs", "message")
    op.drop_column("logs", "source_port")
    op.drop_column("logs", "category")
    op.drop_column("logs", "event_id")
