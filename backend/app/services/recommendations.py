from app.models.security import Recommendation


def recommendations_for(alert_id: str, factors: dict[str, int]) -> list[Recommendation]:
    actions: list[tuple[str, str]] = []
    if "failed_login" in factors or "unknown_location_login" in factors:
        actions.extend(
            [
                ("force_password_reset", "Require a password reset for the affected account."),
                ("enable_mfa", "Confirm multi-factor authentication is enabled for the account."),
            ]
        )
    if "unknown_location_login" in factors:
        actions.append(("block_suspicious_ip", "Review the source IP and block it if the activity is unauthorized."))
    if "sensitive_file_access" in factors:
        actions.append(("review_file_access", "Review recent access to sensitive files and preserve relevant audit logs."))
    actions.append(("monitor_user_activity", "Monitor the affected user and related events during investigation."))
    return [Recommendation(alert_id=alert_id, recommendation_type=kind, message=message) for kind, message in actions]
