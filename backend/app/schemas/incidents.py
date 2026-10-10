from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.security import IncidentStatus


class IncidentCreateRequest(BaseModel):
    alert_id: str = Field(min_length=1, max_length=36)
    assigned_to: str | None = Field(default=None, max_length=36)
    response_action: str | None = Field(default=None, max_length=4000)


class IncidentUpdateRequest(BaseModel):
    assigned_to: str | None = Field(default=None, max_length=36)
    response_action: str | None = Field(default=None, max_length=4000)
    status: IncidentStatus | None = None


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
