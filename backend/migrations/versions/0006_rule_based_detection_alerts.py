"""Add rule metadata, correlation, and alert to log references."""

import sqlalchemy as sa
from alembic import op

revision = "0006_rule_based_detection_alerts"
down_revision = "0005_security_log_ingestion"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_logs_source_event_time", "logs", ["source_ip", "event_time"])
    op.add_column("alerts", sa.Column("detection_rule", sa.String(100), nullable=True))
    op.add_column("alerts", sa.Column("source_ip", sa.String(45), nullable=True))
    op.add_column("alerts", sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True))
    op.add_column("alerts", sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "alerts", sa.Column("occurrence_count", sa.Integer(), nullable=False, server_default="1")
    )
    op.add_column("alerts", sa.Column("correlation_key", sa.String(64), nullable=True))
    op.add_column("alerts", sa.Column("evidence", sa.JSON(), nullable=True))
    op.create_unique_constraint("uq_alerts_correlation_key", "alerts", ["correlation_key"])
    op.create_index(
        "ix_alerts_detection_rule_last_seen", "alerts", ["detection_rule", "last_seen"]
    )
    op.create_table(
        "alert_logs",
        sa.Column("alert_id", sa.String(36), nullable=False),
        sa.Column("log_id", sa.String(36), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["log_id"], ["logs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("alert_id", "log_id"),
    )
    op.create_index("ix_alert_logs_log_id", "alert_logs", ["log_id"])


def downgrade() -> None:
    op.drop_index("ix_alert_logs_log_id", table_name="alert_logs")
    op.drop_table("alert_logs")
    op.drop_index("ix_logs_source_event_time", table_name="logs")
    op.drop_index("ix_alerts_detection_rule_last_seen", table_name="alerts")
    op.drop_constraint("uq_alerts_correlation_key", "alerts", type_="unique")
    op.drop_column("alerts", "evidence")
    op.drop_column("alerts", "correlation_key")
    op.drop_column("alerts", "occurrence_count")
    op.drop_column("alerts", "last_seen")
    op.drop_column("alerts", "first_seen")
    op.drop_column("alerts", "source_ip")
    op.drop_column("alerts", "detection_rule")
