#!/usr/bin/env python3
"""
BootGuard Event Loader
======================

Phase 2 canonical JSONL event reader.

Responsibilities:
    - Read the real BootGuard JSONL event log
    - Normalize v1/v2 event formats
    - Validate event structure
    - Parse timestamps safely
    - Preserve raw event information
    - Support time-range filtering
    - Track malformed records
    - Provide typed SecurityEvent objects
    - Provide useful helper functions for Phase 2 correlation/features

This module does NOT perform:
    - ML
    - anomaly detection
    - risk scoring
    - security decisions

Those responsibilities belong to later Phase 2 modules.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


logger = logging.getLogger("bootguard.event_loader")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

EVENT_LOG = Path("/var/log/bootguard/events.jsonl")

SUPPORTED_SCHEMA_VERSIONS = {1, 2}


# ---------------------------------------------------------------------------
# Typed event representation
# ---------------------------------------------------------------------------

@dataclass
class SecurityEvent:
    """
    Normalized representation of a BootGuard security event.

    Supports:
        - old v1 events
        - hardened v2 events

    The raw JSON payload is preserved so later Phase 2 modules can use
    information that is not part of the normalized representation.
    """

    # Identity
    schema_version: int
    event_id: str

    # Timing
    timestamp: datetime

    # Event classification
    event_type: str
    source: str
    events: list[str]

    # Filesystem target
    path: str

    # Integrity
    integrity_status: str
    expected_sha256: Optional[str]
    actual_sha256: Optional[str]

    # Risk
    risk: str
    risk_score: int
    reason: str

    # Complete original event
    raw: dict[str, Any] = field(repr=False)

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    @property
    def is_integrity_event(self) -> bool:
        """Return True when the event represents an integrity check."""
        return self.event_type == "INTEGRITY_CHECK"

    @property
    def is_filesystem_event(self) -> bool:
        """Return True for filesystem-related events."""
        return self.event_type in {
            "FILESYSTEM_EVENT",
            "INTEGRITY_CHECK",
        }

    @property
    def is_modified(self) -> bool:
        """Return True when the protected file hash changed."""
        return self.integrity_status == "MODIFIED"

    @property
    def is_missing(self) -> bool:
        """Return True when a protected file disappeared."""
        return self.integrity_status == "MISSING"

    @property
    def is_untracked(self) -> bool:
        """Return True for files not present in the trusted baseline."""
        return self.integrity_status == "UNTRACKED"

    @property
    def is_hash_error(self) -> bool:
        """Return True when hashing failed."""
        return self.integrity_status == "HASH_ERROR"

    @property
    def is_suspicious_integrity_event(self) -> bool:
        """
        Return True for integrity outcomes requiring further analysis.

        This is intentionally NOT a maliciousness decision.
        """
        return self.integrity_status in {
            "MODIFIED",
            "MISSING",
            "HASH_ERROR",
        }

    @property
    def is_high_risk(self) -> bool:
        """Return True for HIGH or CRITICAL risk events."""
        return self.risk.upper() in {
            "HIGH",
            "CRITICAL",
        }

    @property
    def event_names_text(self) -> str:
        """Return normalized event names as a single string."""
        return " ".join(self.events)

    @property
    def path_lower(self) -> str:
        """Return lowercase filesystem path."""
        return self.path.lower()


# ---------------------------------------------------------------------------
# Timestamp parsing
# ---------------------------------------------------------------------------

def _parse_timestamp(ts_str: Any) -> datetime:
    """
    Parse an ISO-8601 timestamp into a timezone-aware datetime.

    Supports:
        2026-08-30T16:47:40+00:00
        2026-08-30T16:47:40+05:30
        2026-08-30T16:47:40Z

    Invalid timestamps fall back to Unix epoch.
    """

    if not ts_str:
        logger.warning(
            "Event has no timestamp; using Unix epoch."
        )
        return datetime(1970, 1, 1, tzinfo=timezone.utc)

    try:
        timestamp = datetime.fromisoformat(
            str(ts_str).replace("Z", "+00:00")
        )

        # Make naive timestamps explicitly UTC.
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        return timestamp

    except (ValueError, TypeError):
        logger.warning(
            "Unparseable timestamp '%s'; using Unix epoch.",
            ts_str,
        )

        return datetime(1970, 1, 1, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Safe integer conversion
# ---------------------------------------------------------------------------

def _safe_int(value: Any, default: int = 0) -> int:
    """
    Convert a value to int without allowing malformed event data
    to crash the loader.
    """

    if value is None:
        return default

    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Event list normalization
# ---------------------------------------------------------------------------

def _normalise_events(value: Any) -> list[str]:
    """
    Normalize the inotify event field.

    Expected:
        ["CREATE", "CLOSE_WRITE"]

    Also handles malformed/legacy values gracefully.
    """

    if isinstance(value, list):
        return [
            str(item).upper()
            for item in value
            if item is not None
        ]

    if isinstance(value, str):
        return [value.upper()]

    return []


# ---------------------------------------------------------------------------
# Schema normalization
# ---------------------------------------------------------------------------

def _normalise(raw: dict[str, Any]) -> SecurityEvent:
    """
    Normalize a raw v1 or v2 event into SecurityEvent.

    v1:
        {
            "timestamp": "...",
            "event_type": "...",
            "events": [...],
            "result": {...}
        }

    v2:
        {
            "schema_version": 2,
            "event_id": "...",
            "timestamp": "...",
            "event_type": "...",
            "events": [...],
            "path": "...",
            "integrity_status": "...",
            "expected_sha256": "...",
            "actual_sha256": "...",
            "risk": "...",
            "risk_score": 50,
            "reason": "...",
            "source": "...",
            "result": {...}
        }
    """

    result = raw.get("result", {})

    if not isinstance(result, dict):
        result = {}

    # ------------------------------------------------------------------
    # Schema version
    # ------------------------------------------------------------------

    schema_version = _safe_int(
        raw.get("schema_version", 1),
        default=1,
    )

    if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        logger.debug(
            "Encountered unsupported schema version %s; "
            "loading event using compatible fields.",
            schema_version,
        )

    # ------------------------------------------------------------------
    # Event ID
    # ------------------------------------------------------------------

    event_id = str(
        raw.get("event_id")
        or ""
    )

    # v1 events did not necessarily contain event_id.
    if not event_id:
        event_id = f"legacy-{schema_version}-{id(raw)}"

    # ------------------------------------------------------------------
    # Path
    # ------------------------------------------------------------------

    path = str(
        raw.get("path")
        or result.get("path")
        or ""
    )

    # ------------------------------------------------------------------
    # Integrity status
    # ------------------------------------------------------------------

    integrity_status = str(
        raw.get("integrity_status")
        or result.get("status")
        or ""
    ).upper()

    # ------------------------------------------------------------------
    # Filesystem events
    # ------------------------------------------------------------------

    events = _normalise_events(
        raw.get("events")
    )

    # Some older records may contain events inside result.
    if not events:
        events = _normalise_events(
            result.get("events")
        )

    # ------------------------------------------------------------------
    # Risk
    # ------------------------------------------------------------------

    risk = raw.get("risk")
    risk_score = raw.get("risk_score")
    reason = raw.get("reason")

    # v1 risk information lives inside result["risk"].
    if isinstance(risk, dict):
        risk_dict = risk

        risk = risk_dict.get("risk", "")
        risk_score = risk_dict.get("score", 0)
        reason = risk_dict.get("reason", "")

    elif not risk:
        risk_dict = result.get("risk", {})

        if isinstance(risk_dict, dict):
            risk = risk_dict.get("risk", "")
            risk_score = risk_dict.get("score", 0)
            reason = risk_dict.get("reason", "")

    risk = str(risk or "").upper()
    risk_score = _safe_int(risk_score)
    reason = str(reason or "")

    # ------------------------------------------------------------------
    # Hashes
    # ------------------------------------------------------------------

    expected_sha256 = (
        raw.get("expected_sha256")
        or result.get("expected_sha256")
    )

    actual_sha256 = (
        raw.get("actual_sha256")
        or result.get("actual_sha256")
    )

    # ------------------------------------------------------------------
    # Source
    # ------------------------------------------------------------------

    source = str(
        raw.get("source")
        or "unknown"
    )

    # ------------------------------------------------------------------
    # Create normalized event
    # ------------------------------------------------------------------

    return SecurityEvent(
        schema_version=schema_version,
        event_id=event_id,
        timestamp=_parse_timestamp(
            raw.get("timestamp")
        ),
        event_type=str(
            raw.get("event_type")
            or ""
        ),
        source=source,
        events=events,
        path=path,
        integrity_status=integrity_status,
        expected_sha256=expected_sha256,
        actual_sha256=actual_sha256,
        risk=risk,
        risk_score=risk_score,
        reason=reason,
        raw=raw,
    )


# ---------------------------------------------------------------------------
# Event validation
# ---------------------------------------------------------------------------

def _validate_raw_event(raw: dict[str, Any]) -> bool:
    """
    Perform lightweight structural validation.

    We deliberately do not reject partially populated events because
    BootGuard must remain able to analyze degraded or legacy logs.
    """

    if not isinstance(raw, dict):
        return False

    # An event should at least have one of these identifiers.
    if not any(
        key in raw
        for key in (
            "event_type",
            "timestamp",
            "result",
            "path",
        )
    ):
        return False

    return True


# ---------------------------------------------------------------------------
# Main loader
# ---------------------------------------------------------------------------

def load_events(
    log_path: Path = EVENT_LOG,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
) -> tuple[list[SecurityEvent], int]:
    """
    Load all valid events from BootGuard JSONL log.

    Args:
        log_path:
            JSONL event log path.

        since:
            Optional inclusive lower timestamp boundary.

        until:
            Optional exclusive upper timestamp boundary.

    Returns:
        (
            list[SecurityEvent],
            malformed_line_count
        )

    Behaviour:
        - Missing log -> empty list
        - Empty lines -> ignored
        - Malformed JSON -> counted and skipped
        - Invalid JSON object -> counted and skipped
        - Valid v1/v2 events -> normalized
        - Time filtering -> applied after normalization
    """

    if not log_path.exists():
        logger.info(
            "Event log not found: %s — no events available.",
            log_path,
        )
        return [], 0

    # ---------------------------------------------------------------
    # Normalize filter timestamps
    # ---------------------------------------------------------------

    if since is not None and since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)

    if until is not None and until.tzinfo is None:
        until = until.replace(tzinfo=timezone.utc)

    events: list[SecurityEvent] = []
    malformed = 0

    # ---------------------------------------------------------------
    # Read JSONL
    # ---------------------------------------------------------------

    try:
        with log_path.open(
            "r",
            encoding="utf-8",
            errors="replace",
        ) as fh:

            for line_number, raw_line in enumerate(
                fh,
                start=1,
            ):

                line = raw_line.strip()

                if not line:
                    continue

                # ---------------------------------------------------
                # JSON decoding
                # ---------------------------------------------------

                try:
                    raw = json.loads(line)

                except json.JSONDecodeError as exc:
                    logger.warning(
                        "Malformed JSON at %s line %d: %s",
                        log_path,
                        line_number,
                        exc,
                    )

                    malformed += 1
                    continue

                # ---------------------------------------------------
                # Object validation
                # ---------------------------------------------------

                if not _validate_raw_event(raw):
                    logger.warning(
                        "Invalid event structure at %s line %d.",
                        log_path,
                        line_number,
                    )

                    malformed += 1
                    continue

                # ---------------------------------------------------
                # Normalize
                # ---------------------------------------------------

                try:
                    event = _normalise(raw)

                except Exception as exc:
                    logger.warning(
                        "Failed to normalize event at %s line %d: %s",
                        log_path,
                        line_number,
                        exc,
                    )

                    malformed += 1
                    continue

                # ---------------------------------------------------
                # Time filtering
                # ---------------------------------------------------

                if since is not None:
                    if event.timestamp < since:
                        continue

                if until is not None:
                    if event.timestamp >= until:
                        continue

                events.append(event)

    except PermissionError as exc:
        logger.error(
            "Permission denied reading event log %s: %s",
            log_path,
            exc,
        )
        return [], malformed

    except OSError as exc:
        logger.error(
            "Unable to read event log %s: %s",
            log_path,
            exc,
        )
        return [], malformed

    # ----------------------------------------------------------------
    # Summary
    # ----------------------------------------------------------------

    if malformed:
        logger.warning(
            "Loaded %d events from %s; "
            "%d malformed records skipped.",
            len(events),
            log_path,
            malformed,
        )
    else:
        logger.info(
            "Loaded %d events from %s.",
            len(events),
            log_path,
        )

    return events, malformed


# ---------------------------------------------------------------------------
# Convenience loader
# ---------------------------------------------------------------------------

def load_recent_events(
    limit: int = 100,
    log_path: Path = EVENT_LOG,
) -> tuple[list[SecurityEvent], int]:
    """
    Load events and return the most recent `limit` events.

    This is useful for Phase 2 system analysis without requiring the
    entire historical log to be processed.
    """

    events, malformed = load_events(
        log_path=log_path,
    )

    if limit <= 0:
        return [], malformed

    # Event log is normally chronological, but sorting here guarantees
    # deterministic behaviour.
    events.sort(
        key=lambda event: event.timestamp
    )

    return events[-limit:], malformed


# ---------------------------------------------------------------------------
# Event statistics
# ---------------------------------------------------------------------------

def summarize_events(
    events: list[SecurityEvent],
) -> dict[str, Any]:
    """
    Generate deterministic statistics from normalized events.

    Used later by feature_engine.py and security_analyzer_new.py.
    """

    summary: dict[str, Any] = {
        "total_events": len(events),
        "integrity_events": 0,
        "filesystem_events": 0,
        "modified": 0,
        "missing": 0,
        "untracked": 0,
        "hash_errors": 0,
        "high_risk": 0,
        "critical_risk": 0,
        "event_types": {},
        "integrity_statuses": {},
        "risk_levels": {},
    }

    for event in events:

        # Event-type count
        summary["event_types"][event.event_type] = (
            summary["event_types"].get(
                event.event_type,
                0,
            )
            + 1
        )

        # Integrity-status count
        if event.integrity_status:
            summary["integrity_statuses"][
                event.integrity_status
            ] = (
                summary["integrity_statuses"].get(
                    event.integrity_status,
                    0,
                )
                + 1
            )

        # Risk count
        if event.risk:
            summary["risk_levels"][
                event.risk
            ] = (
                summary["risk_levels"].get(
                    event.risk,
                    0,
                )
                + 1
            )

        # Categories
        if event.is_integrity_event:
            summary["integrity_events"] += 1

        if event.is_filesystem_event:
            summary["filesystem_events"] += 1

        if event.is_modified:
            summary["modified"] += 1

        if event.is_missing:
            summary["missing"] += 1

        if event.is_untracked:
            summary["untracked"] += 1

        if event.is_hash_error:
            summary["hash_errors"] += 1

        if event.risk.upper() == "HIGH":
            summary["high_risk"] += 1

        if event.risk.upper() == "CRITICAL":
            summary["critical_risk"] += 1

    return summary


# ---------------------------------------------------------------------------
# CLI diagnostic
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Standalone diagnostic for the real BootGuard event log.

    This performs NO synthetic testing.
    """

    print("=" * 70)
    print("BootGuard Event Loader")
    print("Phase 2")
    print("=" * 70)
    print()

    print(f"Event log: {EVENT_LOG}")
    print()

    events, malformed = load_events()

    print(f"Events loaded : {len(events)}")
    print(f"Malformed     : {malformed}")
    print()

    summary = summarize_events(events)

    print("SUMMARY")
    print("-" * 70)

    print(
        json.dumps(
            summary,
            indent=2,
        )
    )

    print()

    if events:
        print("LATEST EVENTS")
        print("-" * 70)

        for event in events[-10:]:
            print(
                f"{event.timestamp.isoformat()} | "
                f"{event.event_type:<18} | "
                f"{event.integrity_status:<12} | "
                f"{event.risk:<8} | "
                f"{event.path}"
            )

    else:
        print("No events available.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    main()