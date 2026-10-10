from datetime import UTC, datetime

from pydantic import BaseModel, Field, model_validator


class DetectionRunRequest(BaseModel):
    start_time: datetime | None = None
    end_time: datetime | None = None
    limit: int = Field(default=250, ge=1, le=500)

    @model_validator(mode="after")
    def validate_window(self):
        for field_name in ("start_time", "end_time"):
            value = getattr(self, field_name)
            if value is not None and (value.tzinfo is None or value.utcoffset() is None):
                raise ValueError(f"{field_name} must include a timezone")
        if self.start_time and self.end_time:
            start = self.start_time.astimezone(UTC)
            end = self.end_time.astimezone(UTC)
            if start > end:
                raise ValueError("start_time must not be later than end_time")
            if (end - start).total_seconds() > 24 * 60 * 60:
                raise ValueError("Detection API runs are limited to a 24 hour window")
        return self


class DetectionRunResult(BaseModel):
    analyzed: int
    findings: int


class DetectionRulesResponse(BaseModel):
    rules: list[dict[str, object]]


class DetectionStatusResponse(BaseModel):
    rule_alerts: int
    latest_detection: datetime | None
