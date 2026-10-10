from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator

from app.models.log import EventSeverity


class LogCreateRequest(BaseModel):
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    destination_port: int | None = Field(default=None, ge=1, le=65535)
    event_type: str = Field(min_length=1, max_length=100)
    severity: EventSeverity = EventSeverity.LOW
    raw_log: dict[str, Any] = Field(default_factory=dict)
    username: str | None = Field(default=None, max_length=320)
    hostname: str | None = Field(default=None, max_length=255)

    @field_validator("event_type")
    @classmethod
    def clean_event_type(cls, value: str) -> str:
        value = value.strip()
        if not value or any(ord(character) < 32 for character in value):
            raise ValueError("event_type must be a non-empty printable string")
        return value


class LogEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    source_ip: str | None
    destination_ip: str | None
    destination_port: int | None
    event_type: str | None
    severity: EventSeverity
    raw_log: dict[str, Any]
    created_at: datetime


class LogEventPage(BaseModel):
    items: list[LogEventResponse]
    total: int
    limit: int
    offset: int
