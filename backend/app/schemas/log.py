from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class LogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    uploaded_by: str | None
    source: str | None
    event_time: datetime | None
    ingested_at: datetime
    created_at: datetime | None = None
    event_type: str | None
    username: str | None
    source_ip: str | None
    destination_ip: str | None = None
    destination_port: int | None = None
    severity: str = "low"
    hostname: str | None
    location: str | None
    raw_event: dict[str, Any]


class LogPage(BaseModel):
    items: list[LogResponse]
    total: int = Field(ge=0)
    limit: int
    offset: int


class UploadResponse(BaseModel):
    filename: str
    accepted: int
    alerts_created: int = 0
