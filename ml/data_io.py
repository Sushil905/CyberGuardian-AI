import csv
import json
from pathlib import Path
from typing import Any


def load_events(path: Path) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".json":
        with path.open(encoding="utf-8-sig") as stream:
            data = json.load(stream)
        if isinstance(data, dict):
            data = data.get("events", [data])
        if not isinstance(data, list) or any(not isinstance(row, dict) for row in data):
            raise ValueError("JSON must contain an object, an array of objects, or an events array")
        return data
    if suffix == ".csv":
        with path.open(encoding="utf-8-sig", newline="") as stream:
            rows = list(csv.DictReader(stream))
        if not rows:
            raise ValueError("CSV contains no records")
        return rows
    raise ValueError("Input must be a .csv or .json file")
