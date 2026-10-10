"""Initial CyberGuardian schema.

Revision ID: 0001_initial
Revises:
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("full_name", sa.String(120), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("role", sa.Enum("admin", "security_analyst", name="userrole"), nullable=False, server_default="security_analyst"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("email", name="uq_users_email"),
        mysql_engine="InnoDB",
        mysql_charset="utf8mb4",
    )
    op.create_index("ix_users_role", "users", ["role"])
    op.create_index("ix_users_active", "users", ["is_active"])

    op.create_table(
        "logs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("uploaded_by", sa.String(36), nullable=True),
        sa.Column("source", sa.String(255), nullable=True),
        sa.Column("event_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("event_type", sa.String(100), nullable=True),
        sa.Column("username", sa.String(320), nullable=True),
        sa.Column("source_ip", sa.String(45), nullable=True),
        sa.Column("hostname", sa.String(255), nullable=True),
        sa.Column("location", sa.String(255), nullable=True),
        sa.Column("raw_event", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["uploaded_by"], ["users.id"], ondelete="SET NULL"),
        mysql_engine="InnoDB", mysql_charset="utf8mb4",
    )
    for column in ("event_time", "ingested_at", "event_type", "username", "source_ip", "uploaded_by"):
        op.create_index(f"ix_logs_{column}", "logs", [column])

    op.create_table(
        "threats",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("log_id", sa.String(36), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("threat_type", sa.String(100), nullable=False),
        sa.Column("model_score", sa.Float(), nullable=False),
        sa.Column("is_anomaly", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("features", sa.JSON(), nullable=False),
        sa.Column("detection_version", sa.String(80), nullable=False),
        sa.ForeignKeyConstraint(["log_id"], ["logs.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("log_id", name="uq_threats_log_id"),
        mysql_engine="InnoDB", mysql_charset="utf8mb4",
    )
    op.create_index("ix_threats_detected_at", "threats", ["detected_at"])
    op.create_index("ix_threats_type", "threats", ["threat_type"])
    op.create_index("ix_threats_anomaly", "threats", ["is_anomaly"])

    op.create_table(
        "risk_scores",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("threat_id", sa.String(36), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("severity", sa.Enum("low", "medium", "high", "critical", name="severity"), nullable=False),
        sa.Column("factors", sa.JSON(), nullable=False),
        sa.Column("scored_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("scoring_version", sa.String(80), nullable=False),
        sa.CheckConstraint("score >= 0 AND score <= 100", name="ck_risk_scores_score_range"),
        sa.ForeignKeyConstraint(["threat_id"], ["threats.id"], ondelete="CASCADE"),
        mysql_engine="InnoDB", mysql_charset="utf8mb4",
    )
    op.create_index("ix_risk_scores_threat_id", "risk_scores", ["threat_id"])
    op.create_index("ix_risk_scores_severity", "risk_scores", ["severity"])
    op.create_index("ix_risk_scores_scored_at", "risk_scores", ["scored_at"])

    op.create_table(
        "alerts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("threat_id", sa.String(36), nullable=False),
        sa.Column("risk_score_id", sa.String(36), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", sa.Enum("open", "investigating", "resolved", name="alert_status"), nullable=False, server_default="open"),
        sa.Column("assigned_to", sa.String(36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["threat_id"], ["threats.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["risk_score_id"], ["risk_scores.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["assigned_to"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("risk_score_id", name="uq_alerts_risk_score_id"),
        mysql_engine="InnoDB", mysql_charset="utf8mb4",
    )
    op.create_index("ix_alerts_status_created", "alerts", ["status", "created_at"])
    op.create_index("ix_alerts_threat_id", "alerts", ["threat_id"])
    op.create_index("ix_alerts_assigned_to", "alerts", ["assigned_to"])

    op.create_table(
        "alert_history",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("alert_id", sa.String(36), nullable=False),
        sa.Column("changed_by", sa.String(36), nullable=True),
        sa.Column("old_status", sa.Enum("open", "investigating", "resolved", name="alert_status"), nullable=True),
        sa.Column("new_status", sa.Enum("open", "investigating", "resolved", name="alert_status"), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["changed_by"], ["users.id"], ondelete="SET NULL"),
        mysql_engine="InnoDB", mysql_charset="utf8mb4",
    )
    op.create_index("ix_alert_history_alert_time", "alert_history", ["alert_id", "created_at"])
    op.create_index("ix_alert_history_changed_by", "alert_history", ["changed_by"])

    op.create_table(
        "recommendations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("alert_id", sa.String(36), nullable=False),
        sa.Column("recommendation_type", sa.String(100), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="CASCADE"),
        mysql_engine="InnoDB", mysql_charset="utf8mb4",
    )
    op.create_index("ix_recommendations_alert", "recommendations", ["alert_id"])


def downgrade() -> None:
    op.drop_table("recommendations")
    op.drop_table("alert_history")
    op.drop_table("alerts")
    op.drop_table("risk_scores")
    op.drop_table("threats")
    op.drop_table("logs")
    op.drop_index("ix_users_active", table_name="users")
    op.drop_index("ix_users_role", table_name="users")
    op.drop_table("users")
