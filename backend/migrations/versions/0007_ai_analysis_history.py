"""Add persisted AI alert analysis history."""

import sqlalchemy as sa
from alembic import op

revision = "0007_ai_analysis_history"
down_revision = "0006_rule_based_detection_alerts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_analysis_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("requested_by", sa.String(length=36), nullable=True),
        sa.Column("analysis_result", sa.JSON(), nullable=False),
        sa.Column("provider", sa.String(length=40), nullable=False),
        sa.Column("model_id", sa.String(length=160), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_ai_analysis_history_alert_created",
        "ai_analysis_history",
        ["alert_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_ai_analysis_history_alert_created", table_name="ai_analysis_history")
    op.drop_table("ai_analysis_history")
