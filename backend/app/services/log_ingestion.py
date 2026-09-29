import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, UploadFile, status

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_RECORDS_PER_UPLOAD = 10_000
ALLOWED_EXTENSIONS = {".csv", ".json"}
ALIASES = {
    "event_time": ("event_time", "timestamp", "time", "datetime", "@timestamp"),
    "event_type": ("event_type", "event", "action", "type", "activity"),
    "username": ("username", "user", "user_name", "account", "email"),
    "source_ip": ("source_ip", "src_ip", "ip", "ip_address", "remote_addr", "client_ip"),
    "hostname": ("hostname", "host", "computer", "device"),
    "location": ("location", "geo_location", "country", "region"),
}


def _key(value: str) -> str:
    return re.sub(r"[^a-z0-9@]+", "_", value.strip().lower()).strip("_")


def _normalize_time(value: Any) -> datetime | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid event timestamp: {value}") from exc
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _normalize_record(record: dict[str, Any], source: str) -> dict[str, Any]:
    if not record:
        raise ValueError("Log records cannot be empty")
    normalized_keys = {_key(str(k)): v for k, v in record.items() if k is not None}
    fields: dict[str, Any] = {}
    for field, aliases in ALIASES.items():
        for alias in aliases:
            candidate = normalized_keys.get(_key(alias))
            if candidate is not None and str(candidate).strip():
                fields[field] = candidate
                break
    event_time = _normalize_time(fields.get("event_time"))
    event_type = fields.get("event_type")
    username = fields.get("username")
    source_ip = fields.get("source_ip")
    hostname = fields.get("hostname")
    location = fields.get("location")
    return {
        "source": source[:255],
        "event_time": event_time,
        "event_type": str(event_type)[:100] if event_type is not None else None,
        "username": str(username)[:320] if username is not None else None,
        "source_ip": str(source_ip)[:45] if source_ip is not None else None,
        "hostname": str(hostname)[:255] if hostname is not None else None,
        "location": str(location)[:255] if location is not None else None,
        "raw_event": record,
    }


async def parse_upload(upload: UploadFile) -> list[dict[str, Any]]:
    filename = upload.filename or ""
    extension = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail="Only CSV and JSON files are supported")
    contents = await upload.read(MAX_UPLOAD_BYTES + 1)
    if len(contents) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Upload exceeds 10 MiB limit")
    try:
        text = contents.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="File must be UTF-8 encoded") from exc
    try:
        if extension == ".csv":
            reader = csv.DictReader(io.StringIO(text))
            if not reader.fieldnames or not any(name and name.strip() for name in reader.fieldnames):
                raise ValueError("CSV must include a header row")
            records = [dict(row) for row in reader]
        else:
            decoded = json.loads(text)
            if isinstance(decoded, list):
                records = decoded
            elif isinstance(decoded, dict):
                records = decoded.get("events", [decoded])
            else:
                raise ValueError("JSON must be an object, an array of objects, or an object with an events array")
        if not isinstance(records, list) or not records:
            raise ValueError("Upload contains no log records")
        if len(records) > MAX_RECORDS_PER_UPLOAD:
            raise HTTPException(status_code=413, detail=f"Upload exceeds {MAX_RECORDS_PER_UPLOAD} records")
        if any(not isinstance(record, dict) for record in records):
            raise ValueError("Every log record must be a JSON object")
        return [_normalize_record(record, filename) for record in records]
    except (json.JSONDecodeError, csv.Error, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"Could not parse log file: {exc}") from exc
