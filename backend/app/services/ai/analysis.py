from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.log import Log
from app.models.security import AIAnalysisHistory, Alert, alert_logs
from app.models.user import User
from app.schemas.ai_analysis import (
    AIAnalysisDraft,
    AIAnalysisResponse,
    EvidenceReference,
)
from app.services.ai.ollama import OllamaProvider
from app.services.ai.prompt import SYSTEM_PROMPT, build_user_prompt
from app.services.ai.provider import AIInvalidResponse, AIProvider

MAX_RELATED_LOGS = 25
MAX_FIELD_TEXT = 512
MAX_PROMPT_EVIDENCE_BYTES = 64 * 1024
LOG_FIELDS = (
    "event_time",
    "category",
    "event_type",
    "severity",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "username",
    "hostname",
    "message",
)


class AIAlertNotFound(LookupError):
    pass


def _safe_value(value: Any) -> str | int | float | bool | None:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if hasattr(value, "value"):
        value = value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str):
        return value[:MAX_FIELD_TEXT]
    return None


class AIAnalysisService:
    def __init__(self, db: Session, provider: AIProvider | None = None):
        self.db = db
        self.provider = provider or OllamaProvider()

    def analyze(self, alert_id: str, user: User) -> AIAnalysisResponse:
        alert = self.db.get(Alert, alert_id)
        if alert is None:
            raise AIAlertNotFound("Alert not found")

        logs = list(
            self.db.execute(
                select(
                    Log.id.label("log_id"),
                    *(getattr(Log, field) for field in LOG_FIELDS),
                )
                .join(alert_logs, alert_logs.c.log_id == Log.id)
                .where(alert_logs.c.alert_id == alert_id)
                .order_by(func.coalesce(Log.event_time, Log.ingested_at).desc(), Log.id.desc())
                .limit(MAX_RELATED_LOGS)
            ).mappings().all()
        )
        catalog: dict[str, dict[str, Any]] = {}

        def add_evidence(record_type: str, record_id: str, field: str, value: Any) -> None:
            safe = _safe_value(value)
            if safe is None:
                return
            evidence_id = f"{record_type}:{record_id}:{field}"
            catalog[evidence_id] = {
                "record_type": record_type,
                "record_id": record_id,
                "field": field,
                "value": safe,
            }

        for field in (
            "title",
            "description",
            "severity",
            "status",
            "detection_rule",
            "source_ip",
            "occurrence_count",
            "first_seen",
            "last_seen",
        ):
            add_evidence("alert", alert.id, field, getattr(alert, field))
        if isinstance(alert.evidence, dict):
            for field, value in list(alert.evidence.items())[:20]:
                if isinstance(field, str) and len(field) <= 80:
                    add_evidence("alert", alert.id, f"evidence.{field}", value)
        for log in logs:
            for field in LOG_FIELDS:
                add_evidence("log", log["log_id"], field, log[field])

        while len(build_user_prompt(catalog).encode("utf-8")) > MAX_PROMPT_EVIDENCE_BYTES:
            removed_old_log = False
            for log in reversed(logs):
                log_prefix = f"log:{log['log_id']}:"
                log_evidence_ids = [
                    evidence_id for evidence_id in catalog if evidence_id.startswith(log_prefix)
                ]
                if log_evidence_ids:
                    for evidence_id in log_evidence_ids:
                        del catalog[evidence_id]
                    removed_old_log = True
                    break
            if not removed_old_log:
                raise AIInvalidResponse("Alert evidence exceeds the analysis input limit.")

        try:
            provider_result = self.provider.generate(
                SYSTEM_PROMPT,
                build_user_prompt(catalog),
                AIAnalysisDraft.model_json_schema(),
            )
            draft = AIAnalysisDraft.model_validate_json(provider_result.content)
            if any(item not in catalog for item in draft.supporting_evidence):
                raise AIInvalidResponse("Analysis referenced evidence that was not supplied.")
            facts = []
            for fact in draft.observed_facts:
                if any(evidence_id not in catalog for evidence_id in fact.evidence_ids):
                    raise AIInvalidResponse(
                        "Observed fact referenced evidence that was not supplied."
                    )
                facts.append(fact)
            cited_evidence = list(
                dict.fromkeys(
                    [
                        *draft.supporting_evidence,
                        *(item for fact in facts for item in fact.evidence_ids),
                    ]
                )
            )
            output = AIAnalysisResponse(
                alert_id=alert.id,
                risk_score=draft.risk_score,
                severity_assessment=draft.severity_assessment,
                summary=draft.summary,
                explanation=draft.explanation,
                observed_facts=facts,
                hypotheses=draft.hypotheses,
                supporting_evidence=[
                    EvidenceReference(
                        evidence_id=evidence_id,
                        record_type=catalog[evidence_id]["record_type"],
                        record_id=catalog[evidence_id]["record_id"],
                        field=catalog[evidence_id]["field"],
                        observed_value=catalog[evidence_id]["value"],
                    )
                    for evidence_id in cited_evidence
                ],
                recommended_investigation_steps=draft.recommended_investigation_steps,
                confidence=draft.confidence,
                limitations=draft.limitations,
                provider=provider_result.provider,
                model_id=provider_result.model_id[:160],
                created_at=datetime.now(UTC),
            )
        except AIInvalidResponse:
            raise
        except (ValidationError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise AIInvalidResponse(
                "AI provider returned analysis outside the required schema."
            ) from exc

        persisted_result = output.model_dump(mode="json")
        for evidence in persisted_result["supporting_evidence"]:
            evidence.pop("observed_value", None)
        self.db.add(
            AIAnalysisHistory(
                alert_id=alert.id,
                requested_by=user.id,
                analysis_result=persisted_result,
                provider=provider_result.provider,
                model_id=provider_result.model_id[:160],
            )
        )
        self.db.commit()
        return output
