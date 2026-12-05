from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.security import IncidentStatus


class IncidentCreateRequest(BaseModel):
    alert_id: str = Field(min_length=1, max_length=36)
    assigned_to: str | None = Field(default=None, max_length=36)
    response_action: str | None = Field(default=None, max_length=4000)


class IncidentUpdateRequest(BaseModel):
    assigned_to: str | None = Field(default=None, max_length=36)
    response_action: str | None = Field(default=None, max_length=4000)
    status: IncidentStatus | None = None

    @field_validator("status", mode="before")
    @classmethod
    def reject_null_status(cls, value: Any) -> Any:
        if value is None:
            raise ValueError("status must not be null")
        return value


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    alert_id: str
    assigned_to: str | None
    response_action: str | None
    status: IncidentStatus
    created_at: datetime
    updated_at: datetime


class IncidentPage(BaseModel):
    items: list[IncidentResponse]
    total: int
    limit: int
    offset: int
