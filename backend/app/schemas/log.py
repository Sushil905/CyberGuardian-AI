import json
from datetime import UTC, datetime
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    JsonValue,
    field_validator,
    model_validator,
)

from app.core.config import settings
from app.models.log import EventSeverity, LogCategory


class LogCreate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    event_id: str | None = Field(default=None, min_length=1, max_length=128)
    category: LogCategory = LogCategory.SYSTEM
    event_type: str = Field(min_length=1, max_length=100)
    severity: EventSeverity = EventSeverity.LOW
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    source_port: int | None = Field(default=None, strict=True, ge=1, le=65535)
    destination_port: int | None = Field(default=None, strict=True, ge=1, le=65535)
    message: str | None = Field(default=None, max_length=4096)
    timestamp: datetime | None = None
    raw_log: dict[str, JsonValue] | None = None
    metadata: dict[str, JsonValue] | None = None
    username: str | None = Field(default=None, max_length=320)
    hostname: str | None = Field(default=None, max_length=255)
    location: str | None = Field(default=None, max_length=255)
    source: str | None = Field(default=None, max_length=255)

    @field_validator("event_id")
    @classmethod
    def clean_event_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("event_id must not be blank")
        if any(ord(character) < 32 for character in value):
            raise ValueError("event_id must contain printable characters")
        return value

    @field_validator("event_type")
    @classmethod
    def clean_event_type(cls, value: str) -> str:
        value = value.strip()
        if not value or any(ord(character) < 32 for character in value):
            raise ValueError("event_type must be a non-empty printable string")
        return value

    @field_validator("timestamp")
    @classmethod
    def normalize_timestamp(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone, such as Z or +00:00")
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def limit_structured_data_size(self):
        try:
            payload = json.dumps(
                {"raw_log": self.raw_log, "metadata": self.metadata},
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("raw_log and metadata must contain JSON-compatible values") from exc
        if len(payload) > settings.log_max_json_bytes:
            raise ValueError(
                f"raw_log and metadata must total at most {settings.log_max_json_bytes} bytes"
            )
        return self


class BulkLogCreate(BaseModel):
    logs: list[LogCreate] = Field(min_length=1, max_length=10_000)

    @field_validator("logs")
    @classmethod
    def configured_batch_limit(cls, value: list[LogCreate]) -> list[LogCreate]:
        if len(value) > settings.log_bulk_max_records:
            raise ValueError(
                f"A bulk request may contain at most {settings.log_bulk_max_records} logs"
            )
        return value


class LogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    event_id: str | None
    category: LogCategory
    event_type: str
    severity: EventSeverity
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    message: str | None
    timestamp: datetime | None = Field(validation_alias="event_time")
    created_at: datetime
    raw_log: dict[str, Any] = Field(validation_alias="raw_event")
    metadata: dict[str, Any] | None = Field(validation_alias="event_metadata")
    username: str | None
    hostname: str | None
    location: str | None
    source: str | None

    @field_validator("timestamp", "created_at")
    @classmethod
    def represent_database_times_as_utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class LogPagination(BaseModel):
    page: int
    page_size: int
    total_items: int
    total_pages: int


class LogListResponse(BaseModel):
    items: list[LogResponse]
    pagination: LogPagination
    # Keep the original flat fields for clients built against the previous endpoint.
    total: int
    limit: int
    offset: int


class BulkLogResponse(BaseModel):
    accepted: int
    log_ids: list[str]


class UploadResponse(BaseModel):
    filename: str
    accepted: int
    alerts_created: int = 0
