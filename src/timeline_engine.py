"""Machine-readable chronological timeline built from existing BootGuard evidence."""
from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from event_loader import SecurityEvent
from storage import TIMELINE_FILE, atomic_json, read_json

TIMELINE_SCHEMA_VERSION = 2

def build_timeline(events: list[SecurityEvent], results: list[Any] | None = None,
                   incidents: list[dict] | None = None) -> list[dict]:
    by_id = {getattr(item, "event_id", ""): item for item in results or []}
    incident_by_event = {event_id: item["incident_id"] for item in incidents or []
                         for event_id in item.get("event_ids", [])}
    items = []
    for event in events:
        result = by_id.get(event.event_id)
        context = getattr(result, "context", {}) if result else {}
        items.append({"timestamp": event.timestamp.isoformat(), "type": "filesystem",
            "event_id": event.event_id, "path": event.path, "event": event.event_type,
            "integrity": event.integrity_status, "risk": event.risk, "risk_score": event.risk_score,
            "classification": getattr(result, "classification", None), "final_score": getattr(result, "score", None),
            "ml_status": context.get("ml_status"), "ml_anomaly_score": context.get("ml_anomaly_score"),
            "correlation_decision": context.get("correlation_classification", "UNVERIFIED"),
            "incident_id": incident_by_event.get(event.event_id), "reason": event.reason})
    return sorted(items, key=lambda item: item["timestamp"])

def save_timeline(items: list[dict], path: Path = TIMELINE_FILE) -> Path:
    return atomic_json(path, {"schema_version": TIMELINE_SCHEMA_VERSION,
                              "generated_at": datetime.now(timezone.utc).isoformat(), "events": items})

def load_timeline(path: Path = TIMELINE_FILE) -> dict:
    return read_json(path, {"schema_version": TIMELINE_SCHEMA_VERSION, "events": []})
