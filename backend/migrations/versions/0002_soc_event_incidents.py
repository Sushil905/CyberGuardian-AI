"""Add normalized SOC event fields, rule alert severity, and incidents.

Revision ID: 0002_soc_event_incidents
Revises: 0001_initial
"""
import sqlalchemy as sa
from alembic import op

revision = "0002_soc_event_incidents"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("logs", sa.Column("destination_ip", sa.String(45), nullable=True))
    op.add_column("logs", sa.Column("destination_port", sa.Integer(), nullable=True))
    op.add_column(
        "logs",
        sa.Column(
            "severity",
            sa.Enum("low", "medium", "high", "critical", name="eventseverity"),
            nullable=False,
            server_default="low",
        ),
    )
    op.add_column(
        "logs",
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_logs_destination_ip", "logs", ["destination_ip"])
    op.create_index("ix_logs_created_at", "logs", ["created_at"])
    op.create_index("ix_logs_severity", "logs", ["severity"])

    op.add_column(
        "alerts",
        sa.Column(
            "severity",
            sa.Enum("low", "medium", "high", "critical", name="severity"),
            nullable=False,
            server_default="low",
        ),
    )
    op.execute(
        "UPDATE alerts a JOIN risk_scores r ON r.id = a.risk_score_id SET a.severity = r.severity"
    )
    op.alter_column(
        "alerts",
        "status",
        existing_type=sa.Enum("open", "investigating", "resolved", name="alert_status"),
        type_=sa.Enum(
            "new", "open", "investigating", "resolved", "false_positive", name="alert_status"
        ),
        existing_nullable=False,
        existing_server_default="open",
        server_default="new",
    )
    for column in ("old_status", "new_status"):
        op.alter_column(
            "alert_history",
            column,
            existing_type=sa.Enum("open", "investigating", "resolved", name="alert_status"),
            type_=sa.Enum(
                "new", "open", "investigating", "resolved", "false_positive", name="alert_status"
            ),
            existing_nullable=(column == "old_status"),
        )

    op.create_table(
        "incidents",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("alert_id", sa.String(36), nullable=False),
        sa.Column("assigned_to", sa.String(36), nullable=True),
        sa.Column("response_action", sa.Text(), nullable=True),
        sa.Column(
            "status",
            sa.Enum("open", "investigating", "resolved", name="incidentstatus"),
            nullable=False,
            server_default="open",
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["assigned_to"], ["users.id"], ondelete="SET NULL"),
        mysql_engine="InnoDB",
        mysql_charset="utf8mb4",
    )
    op.create_index("ix_incidents_alert_id", "incidents", ["alert_id"])
    op.create_index("ix_incidents_assigned_to", "incidents", ["assigned_to"])
    op.create_index("ix_incidents_status_created", "incidents", ["status", "created_at"])


def downgrade() -> None:
    op.drop_table("incidents")
    for column in ("old_status", "new_status"):
        op.alter_column(
            "alert_history",
            column,
            existing_type=sa.Enum(
                "new", "open", "investigating", "resolved", "false_positive", name="alert_status"
            ),
            type_=sa.Enum("open", "investigating", "resolved", name="alert_status"),
            existing_nullable=(column == "old_status"),
        )
    op.alter_column(
        "alerts",
        "status",
        existing_type=sa.Enum(
            "new", "open", "investigating", "resolved", "false_positive", name="alert_status"
        ),
        type_=sa.Enum("open", "investigating", "resolved", name="alert_status"),
        existing_nullable=False,
        existing_server_default="new",
        server_default="open",
    )
    op.drop_column("alerts", "severity")
    op.drop_index("ix_logs_severity", table_name="logs")
    op.drop_index("ix_logs_created_at", table_name="logs")
    op.drop_index("ix_logs_destination_ip", table_name="logs")
    op.drop_column("logs", "created_at")
    op.drop_column("logs", "severity")
    op.drop_column("logs", "destination_port")
    op.drop_column("logs", "destination_ip")
