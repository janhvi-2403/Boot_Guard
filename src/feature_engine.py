#!/usr/bin/env python3
"""
BootGuard Feature Engine
=========================
Extracts per-event and aggregate security features from normalised
BootGuard events for use in behavioral profiling and anomaly detection.

Feature categories:
  1. Categorical   — event type, inotify operations, integrity status, risk
  2. Temporal      — hour of day, day of week, time since last event
  3. Path          — component type, is_protected, path hash
  4. Frequency     — per-file event count, burst detection
  5. Aggregate     — global counts, risk distribution

Component classification (BOSS GNU/Linux 6.1.x, i386-pc GRUB, no UEFI/TPM):
  KERNEL      — vmlinuz-*
  INITRD      — initrd.img-*
  SYSTEM_MAP  — System.map-*
  CONFIG      — config-*
  GRUB_CFG    — grub/grub.cfg
  GRUB_ENV    — grub/grubenv
  GRUB_MOD    — grub/i386-pc/*.mod, *.img, *.lst
  GRUB_FONT   — grub/fonts/*
  GRUB_LOCALE — grub/locale/*
  OTHER_BOOT  — anything else in /boot
  UNKNOWN     — path outside /boot or unclassified
"""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from event_loader import SecurityEvent

logger = logging.getLogger("bootguard.feature_engine")

# ---------------------------------------------------------------------------
# Component classification
# ---------------------------------------------------------------------------

COMPONENT_RULES: list[tuple[str, str]] = [
    # Order matters — first match wins
    ("/boot/vmlinuz-",             "KERNEL"),
    ("/boot/initrd.img-",          "INITRD"),
    ("/boot/System.map-",          "SYSTEM_MAP"),
    ("/boot/config-",              "CONFIG"),
    ("/boot/grub/grub.cfg",        "GRUB_CFG"),
    ("/boot/grub/grubenv",         "GRUB_ENV"),
    ("/boot/grub/i386-pc/",        "GRUB_MOD"),
    ("/boot/grub/fonts/",          "GRUB_FONT"),
    ("/boot/grub/locale/",         "GRUB_LOCALE"),
    ("/boot/",                     "OTHER_BOOT"),
]

# Protected files that are highest-criticality (matches risk_engine rules)
PROTECTED_PATHS: frozenset[str] = frozenset({
    "/boot/grub/grub.cfg",
})
PROTECTED_PREFIXES: tuple[str, ...] = (
    "/boot/vmlinuz-",
    "/boot/initrd.img-",
    "/boot/System.map-",
    "/boot/config-",
)


def classify_component(path: str) -> str:
    """
    Map a /boot path to its component type.

    Returns one of the COMPONENT_RULES values or 'UNKNOWN'.
    """
    for prefix, component in COMPONENT_RULES:
        if path.startswith(prefix) or path == prefix.rstrip("/"):
            return component
    return "UNKNOWN"


def is_protected(path: str) -> bool:
    """Return True if path is a high-criticality protected boot file."""
    return path in PROTECTED_PATHS or path.startswith(PROTECTED_PREFIXES)


# ---------------------------------------------------------------------------
# Per-event features
# ---------------------------------------------------------------------------

@dataclass
class EventFeatures:
    """
    Feature vector for a single security event.

    All features are plain Python types (int, float, str, bool) for
    easy serialisation to CSV/JSON.
    """
    # Identity
    event_id: str
    timestamp_iso: str

    # Temporal
    hour: int                    # 0-23 UTC
    day_of_week: int             # 0=Monday, 6=Sunday
    day_of_week_name: str        # e.g. "Monday"

    # Filesystem operation
    event_type: str              # INTEGRITY_CHECK | FILESYSTEM_EVENT | OVERFLOW_RESCAN
    inotify_ops: str             # comma-joined list e.g. "MODIFY,CLOSE_WRITE"
    has_create: bool
    has_modify: bool
    has_close_write: bool
    has_delete: bool
    has_move: bool
    has_attrib: bool

    # Path
    path: str
    component: str               # KERNEL | INITRD | GRUB_CFG | ... | UNKNOWN
    is_protected_file: bool

    # Integrity
    integrity_status: str        # UNCHANGED | MODIFIED | MISSING | UNTRACKED | HASH_ERROR
    has_hash_change: bool        # True only for MODIFIED
    expected_sha256: Optional[str]
    actual_sha256: Optional[str]

    # Risk
    risk: str                    # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    risk_score: int

    # Frequency context (filled in by extract_features_with_context)
    file_event_count: int = 0    # how many times this path has appeared so far
    file_modify_count: int = 0   # MODIFIED events for this path so far
    burst_flag: bool = False     # True if N events on same path within T seconds


@dataclass
class AggregateFeatures:
    """
    Aggregate feature vector across a set of events.
    Used for behavioral profiling and report generation.
    """
    total_events: int = 0

    # Status distribution
    count_unchanged: int = 0
    count_modified: int = 0
    count_missing: int = 0
    count_untracked: int = 0
    count_hash_error: int = 0

    # Risk distribution
    count_critical: int = 0
    count_high: int = 0
    count_medium: int = 0
    count_low: int = 0

    # Inotify operation distribution
    count_create: int = 0
    count_modify: int = 0
    count_delete: int = 0
    count_move: int = 0
    count_attrib: int = 0
    count_close_write: int = 0
    count_overflow: int = 0

    # Component distribution
    component_counts: dict[str, int] = field(default_factory=dict)

    # Temporal
    hour_distribution: dict[int, int] = field(default_factory=dict)   # hour → count
    day_distribution: dict[int, int] = field(default_factory=dict)    # dow → count

    # Path frequency
    path_event_counts: dict[str, int] = field(default_factory=dict)
    path_modify_counts: dict[str, int] = field(default_factory=dict)

    # Uniqueness
    unique_paths: int = 0
    unique_components: int = 0

    # Protected file activity
    protected_file_events: int = 0
    protected_file_modifications: int = 0

    # Analysis window
    earliest_event: Optional[str] = None
    latest_event: Optional[str] = None


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

# Burst detection parameters
BURST_WINDOW_SECONDS = 60    # time window for burst detection
BURST_THRESHOLD = 5          # events on same path within window = burst


def extract_single_event_features(event: SecurityEvent) -> EventFeatures:
    """Extract static per-event features (no temporal context required)."""
    ops = set(event.events)
    component = classify_component(event.path)
    protected = is_protected(event.path)

    dow = event.timestamp.weekday()
    day_names = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

    return EventFeatures(
        event_id=event.event_id or "",
        timestamp_iso=event.timestamp.isoformat(),
        hour=event.timestamp.hour,
        day_of_week=dow,
        day_of_week_name=day_names[dow],
        event_type=event.event_type,
        inotify_ops=",".join(sorted(event.events)),
        has_create="CREATE" in ops,
        has_modify="MODIFY" in ops,
        has_close_write="CLOSE_WRITE" in ops,
        has_delete="DELETE" in ops or "DELETE_SELF" in ops,
        has_move="MOVED_FROM" in ops or "MOVED_TO" in ops or "MOVE_SELF" in ops,
        has_attrib="ATTRIB" in ops,
        path=event.path,
        component=component,
        is_protected_file=protected,
        integrity_status=event.integrity_status,
        has_hash_change=(event.integrity_status == "MODIFIED"),
        expected_sha256=event.expected_sha256,
        actual_sha256=event.actual_sha256,
        risk=event.risk,
        risk_score=event.risk_score,
    )


def extract_features_with_context(
    events: list[SecurityEvent],
    burst_window: int = BURST_WINDOW_SECONDS,
    burst_threshold: int = BURST_THRESHOLD,
) -> list[EventFeatures]:
    """
    Extract per-event features with frequency and burst context.

    Processes events in timestamp order. Tracks per-file event counts
    and detects bursts (N events on same path within a time window).

    Args:
        events:          List of SecurityEvent (any order — sorted internally).
        burst_window:    Seconds within which N events on same path = burst.
        burst_threshold: Number of events that constitutes a burst.

    Returns:
        List of EventFeatures in timestamp order.
    """
    sorted_events = sorted(events, key=lambda e: e.timestamp)

    # Per-file tracking
    path_event_count: Counter[str] = Counter()
    path_modify_count: Counter[str] = Counter()
    # path → list of timestamps (for burst detection)
    path_timestamps: defaultdict[str, list[datetime]] = defaultdict(list)

    result: list[EventFeatures] = []

    for event in sorted_events:
        ef = extract_single_event_features(event)

        # Update running counts
        path_event_count[event.path] += 1
        if event.integrity_status == "MODIFIED":
            path_modify_count[event.path] += 1

        ef.file_event_count = path_event_count[event.path]
        ef.file_modify_count = path_modify_count[event.path]

        # Burst detection
        path_timestamps[event.path].append(event.timestamp)
        window_start = event.timestamp - timedelta(seconds=burst_window)
        recent = [t for t in path_timestamps[event.path] if t >= window_start]
        ef.burst_flag = len(recent) >= burst_threshold

        result.append(ef)

    return result


def compute_aggregate(events: list[SecurityEvent]) -> AggregateFeatures:
    """
    Compute aggregate feature statistics across a list of events.

    Used for behavioral profile building and report generation.
    """
    agg = AggregateFeatures(total_events=len(events))

    path_events: Counter[str] = Counter()
    path_modifies: Counter[str] = Counter()
    component_counter: Counter[str] = Counter()
    hour_counter: Counter[int] = Counter()
    dow_counter: Counter[int] = Counter()

    earliest: Optional[datetime] = None
    latest: Optional[datetime] = None

    for event in events:
        # Status distribution
        status = event.integrity_status
        if status == "UNCHANGED":   agg.count_unchanged += 1
        elif status == "MODIFIED":  agg.count_modified += 1
        elif status == "MISSING":   agg.count_missing += 1
        elif status == "UNTRACKED": agg.count_untracked += 1
        elif status == "HASH_ERROR":agg.count_hash_error += 1

        # Risk distribution
        risk = event.risk
        if risk == "CRITICAL":  agg.count_critical += 1
        elif risk == "HIGH":    agg.count_high += 1
        elif risk == "MEDIUM":  agg.count_medium += 1
        elif risk == "LOW":     agg.count_low += 1

        # Inotify operations
        ops = set(event.events)
        if "CREATE" in ops:      agg.count_create += 1
        if "MODIFY" in ops:      agg.count_modify += 1
        if "DELETE" in ops or "DELETE_SELF" in ops:  agg.count_delete += 1
        if "MOVED_FROM" in ops or "MOVED_TO" in ops: agg.count_move += 1
        if "ATTRIB" in ops:      agg.count_attrib += 1
        if "CLOSE_WRITE" in ops: agg.count_close_write += 1
        if "Q_OVERFLOW" in ops:  agg.count_overflow += 1

        # Component
        comp = classify_component(event.path)
        component_counter[comp] += 1

        # Temporal
        hour_counter[event.timestamp.hour] += 1
        dow_counter[event.timestamp.weekday()] += 1

        # Path frequency
        path_events[event.path] += 1
        if event.integrity_status == "MODIFIED":
            path_modifies[event.path] += 1

        # Protected file activity
        if is_protected(event.path):
            agg.protected_file_events += 1
            if event.integrity_status == "MODIFIED":
                agg.protected_file_modifications += 1

        # Time window
        if earliest is None or event.timestamp < earliest:
            earliest = event.timestamp
        if latest is None or event.timestamp > latest:
            latest = event.timestamp

    agg.component_counts = dict(component_counter)
    agg.hour_distribution = dict(hour_counter)
    agg.day_distribution = dict(dow_counter)
    agg.path_event_counts = dict(path_events)
    agg.path_modify_counts = dict(path_modifies)
    agg.unique_paths = len(path_events)
    agg.unique_components = len(component_counter)
    agg.earliest_event = earliest.isoformat() if earliest else None
    agg.latest_event = latest.isoformat() if latest else None

    return agg
