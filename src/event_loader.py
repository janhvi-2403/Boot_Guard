#!/usr/bin/env python3
"""
BootGuard Event Loader
=======================
Canonical JSONL event reader shared by all Phase 2 modules.

Handles:
  - Missing event log (returns empty list, does not raise)
  - Malformed JSON lines (counted, skipped, not silently dropped)
  - Schema version differences (v1 and v2 events both usable)
  - Optional time-range filtering
  - Returns typed SecurityEvent dataclasses for type safety

Schema version notes:
  v1 events (old monitor): timestamp, event_type, events, result
  v2 events (hardened monitor): adds schema_version, event_id, path,
    integrity_status, expected_sha256, actual_sha256, risk, risk_score,
    reason, source, result
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

logger = logging.getLogger("bootguard.event_loader")

EVENT_LOG = Path("/var/log/bootguard/events.jsonl")


# ---------------------------------------------------------------------------
# Typed event representation
# ---------------------------------------------------------------------------

@dataclass
class SecurityEvent:
    """
    Normalised representation of a BootGuard security event.

    Works with both v1 and v2 log schema — v1 fields are derived from
    the nested 'result' dict.
    """
    # Core identity
    schema_version: int
    event_id: str
    timestamp: datetime
    event_type: str
    source: str

    # Filesystem operation
    events: list[str]       # inotify event names e.g. ["MODIFY", "CLOSE_WRITE"]

    # Integrity result
    path: str
    integrity_status: str   # UNCHANGED | MODIFIED | MISSING | UNTRACKED | HASH_ERROR
    expected_sha256: Optional[str]
    actual_sha256: Optional[str]

    # Risk assessment
    risk: str               # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    risk_score: int
    reason: str

    # Raw payload (preserved for Phase 2 feature extraction)
    raw: dict = field(repr=False)


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _parse_timestamp(ts_str: str) -> datetime:
    """
    Parse an ISO 8601 timestamp string into a timezone-aware datetime.

    Handles both UTC 'Z' suffix (Python <3.11) and offset-aware strings.
    Falls back to epoch on parse failure.
    """
    if not ts_str:
        return datetime(1970, 1, 1, tzinfo=timezone.utc)
    try:
        # Python 3.11+ handles 'Z' natively
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        logger.debug("Unparseable timestamp '%s' — using epoch.", ts_str)
        return datetime(1970, 1, 1, tzinfo=timezone.utc)


def _normalise(raw: dict) -> SecurityEvent:
    """
    Normalise a raw event dict (v1 or v2) into a SecurityEvent.

    v1 format: {timestamp, event_type, events, result: {status, path, risk: {...}}}
    v2 format: {schema_version, event_id, timestamp, event_type, events,
                path, integrity_status, risk, risk_score, reason, source, result}
    """
    schema_ver = raw.get("schema_version", 1)
    result = raw.get("result", {})

    # --- Path ---
    path = raw.get("path") or result.get("path", "")

    # --- Integrity status ---
    integrity_status = (
        raw.get("integrity_status")
        or result.get("status", "")
    )

    # --- Risk (v2 has flat fields; v1 nests in result["risk"]) ---
    raw_risk = raw.get("risk") or ""
    raw_score = raw.get("risk_score") or 0
    raw_reason = raw.get("reason") or ""

    if not raw_risk:
        # v1 format — risk is nested dict in result
        risk_dict = result.get("risk", {})
        if isinstance(risk_dict, dict):
            raw_risk = risk_dict.get("risk", "")
            raw_score = risk_dict.get("score", 0)
            raw_reason = risk_dict.get("reason", "")

    return SecurityEvent(
        schema_version=schema_ver,
        event_id=raw.get("event_id", ""),
        timestamp=_parse_timestamp(raw.get("timestamp", "")),
        event_type=raw.get("event_type", ""),
        source=raw.get("source", "unknown"),
        events=raw.get("events", []),
        path=path,
        integrity_status=integrity_status,
        expected_sha256=raw.get("expected_sha256") or result.get("expected_sha256"),
        actual_sha256=raw.get("actual_sha256") or result.get("actual_sha256"),
        risk=raw_risk,
        risk_score=int(raw_score) if raw_score else 0,
        reason=raw_reason,
        raw=raw,
    )


def load_events(
    log_path: Path = EVENT_LOG,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
) -> tuple[list[SecurityEvent], int]:
    """
    Load and normalise all valid security events from JSONL log.

    Args:
        log_path: Path to events.jsonl. Defaults to system path.
        since:    If provided, only return events at or after this datetime.
        until:    If provided, only return events before this datetime.

    Returns:
        Tuple of (events list, malformed_line_count).
        malformed_line_count > 0 should be surfaced as a warning.

    Design:
        - Missing log file → returns ([], 0) — not an error.
        - Malformed lines → skipped and counted, not silently dropped.
        - Old v1 events are accepted alongside new v2 events.
    """
    if not log_path.exists():
        logger.info("Event log not found: %s — no events to load.", log_path)
        return [], 0

    events: list[SecurityEvent] = []
    malformed = 0

    with log_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_number, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                logger.warning(
                    "Malformed JSON at %s line %d: %s",
                    log_path, line_number, exc,
                )
                malformed += 1
                continue

            if not isinstance(raw, dict):
                logger.warning(
                    "Non-object JSON at %s line %d — skipping.",
                    log_path, line_number,
                )
                malformed += 1
                continue

            event = _normalise(raw)

            # Time-range filter
            if since and event.timestamp < since:
                continue
            if until and event.timestamp >= until:
                continue

            events.append(event)

    if malformed:
        logger.warning(
            "Loaded %d events from %s (%d malformed lines skipped).",
            len(events), log_path, malformed,
        )
    else:
        logger.info("Loaded %d events from %s.", len(events), log_path)

    return events, malformed
