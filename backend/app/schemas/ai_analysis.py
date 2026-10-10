from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

ShortText = Annotated[str, Field(min_length=1, max_length=1000)]


class ObservedFact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    statement: str = Field(min_length=1, max_length=1000)
    evidence_ids: list[str] = Field(min_length=1, max_length=10)


class AIAnalysisDraft(BaseModel):
    """Constrained provider output. Evidence is referenced by service-issued IDs."""

    model_config = ConfigDict(extra="forbid")

    risk_score: int = Field(ge=0, le=100)
    severity_assessment: Literal["low", "medium", "high", "critical"]
    summary: str = Field(min_length=1, max_length=1000)
    explanation: str = Field(min_length=1, max_length=4000)
    observed_facts: list[ObservedFact] = Field(max_length=20)
    hypotheses: list[ShortText] = Field(max_length=20)
    supporting_evidence: list[str] = Field(max_length=30)
    recommended_investigation_steps: list[ShortText] = Field(max_length=20)
    confidence: Literal["low", "medium", "high"]
    limitations: list[ShortText] = Field(max_length=20)


class EvidenceReference(BaseModel):
    evidence_id: str
    record_type: Literal["alert", "log"]
    record_id: str
    field: str
    observed_value: str | int | float | bool | None


class AIAnalysisResponse(BaseModel):
    alert_id: str
    risk_score: int = Field(ge=0, le=100)
    severity_assessment: Literal["low", "medium", "high", "critical"]
    summary: str
    explanation: str
    observed_facts: list[ObservedFact]
    hypotheses: list[ShortText]
    supporting_evidence: list[EvidenceReference]
    recommended_investigation_steps: list[ShortText]
    confidence: Literal["low", "medium", "high"]
    limitations: list[ShortText]
    provider: str = Field(max_length=40)
    model_id: str = Field(max_length=160)
    created_at: datetime
