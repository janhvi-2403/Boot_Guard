#!/usr/bin/env python3
"""
BootGuard Feature Engine
========================

Phase 2 Feature Extraction Engine.

Purpose:
    Convert SecurityEvent objects and REAL system context into
    ML-ready behavioral features.

Phase 2 additions:
    - System-context features
    - Event-correlation features
    - Package-manager activity context
    - Journal activity context
    - Package ownership context
    - Boot/session context
    - Temporal context
    - Frequency/burst features
    - Correlation severity features

Design:
    This module remains backward-compatible with Phase 1 events.

    Context is optional:

        extract_features_with_context(events)

    or:

        extract_features_with_context(
            events,
            system_context=ctx
        )

BOSS Linux:
    Designed for BOSS GNU/Linux 10 / Debian 12 based systems.

IMPORTANT:
    This module extracts features.

    It does NOT make the final security decision.

    Final security analysis remains with:
        risk_engine_new.py
        anomaly_detector.py
        security_analyzer_new.py
"""

from __future__ import annotations

import logging

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Optional

from event_loader import SecurityEvent


logger = logging.getLogger("bootguard.feature_engine")


# ============================================================================
# COMPONENT CLASSIFICATION
# ============================================================================

COMPONENT_RULES: list[tuple[str, str]] = [
    ("/boot/vmlinuz-", "KERNEL"),
    ("/boot/initrd.img-", "INITRD"),
    ("/boot/System.map-", "SYSTEM_MAP"),
    ("/boot/config-", "CONFIG"),
    ("/boot/grub/grub.cfg", "GRUB_CFG"),
    ("/boot/grub/grubenv", "GRUB_ENV"),
    ("/boot/grub/i386-pc/", "GRUB_MOD"),
    ("/boot/grub/fonts/", "GRUB_FONT"),
    ("/boot/grub/locale/", "GRUB_LOCALE"),
    ("/boot/", "OTHER_BOOT"),
]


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
    Classify a filesystem path into a boot component.
    """

    if not path:
        return "UNKNOWN"

    normalised = path.replace("//", "/")

    for prefix, component in COMPONENT_RULES:

        if (
            normalised.startswith(prefix)
            or normalised == prefix.rstrip("/")
        ):
            return component

    return "UNKNOWN"


def is_protected(path: str) -> bool:
    """
    Return True when the path belongs to a critical boot component.
    """

    if not path:
        return False

    normalised = path.replace("//", "/")

    return (
        normalised in PROTECTED_PATHS
        or normalised.startswith(PROTECTED_PREFIXES)
    )


# ============================================================================
# CONTEXT HELPERS
# ============================================================================

def _get_nested(
    data: Any,
    *keys: str,
    default: Any = None,
) -> Any:
    """
    Safely retrieve a nested dictionary value.

    Example:

        _get_nested(
            context,
            "dpkg",
            "activity_found"
        )

    returns:

        context["dpkg"]["activity_found"]

    Supports dictionaries and objects.
    """

    current = data

    for key in keys:

        if current is None:
            return default

        if isinstance(current, dict):

            if key not in current:
                return default

            current = current[key]

        else:

            if not hasattr(current, key):
                return default

            current = getattr(current, key)

    return current


def _context_value(
    context: Any,
    *keys: str,
    default: Any = None,
) -> Any:
    """
    Backward-compatible context lookup.

    First attempts a direct lookup.

    This allows older flat context structures to continue working.
    """

    if context is None:
        return default

    for key in keys:

        if isinstance(context, dict):

            if key in context:
                return context[key]

        else:

            if hasattr(context, key):
                return getattr(context, key)

    return default


def _bool_value(value: Any) -> bool:
    """
    Safely convert a context value to bool.
    """

    if isinstance(value, bool):
        return value

    if isinstance(value, str):

        return value.strip().lower() in {
            "true",
            "1",
            "yes",
            "active",
            "available",
        }

    return bool(value)


def _bool_context(
    context: Any,
    *keys: str,
) -> bool:
    """
    Read a boolean context value safely.
    """

    value = _context_value(
        context,
        *keys,
        default=False,
    )

    return _bool_value(value)


# ============================================================================
# REAL SYSTEM CONTEXT EXTRACTION
# ============================================================================

def _extract_dpkg_activity(
    system_context: Any,
) -> bool:
    """
    Read DPKG activity from system_context.py.

    Current structure:

        context["dpkg"]["activity_found"]
    """

    nested_value = _get_nested(
        system_context,
        "dpkg",
        "activity_found",
        default=None,
    )

    if nested_value is not None:
        return _bool_value(nested_value)

    # Backward compatibility.
    return _bool_context(
        system_context,
        "dpkg_activity",
    )


def _extract_apt_activity(
    system_context: Any,
) -> bool:
    """
    Read APT activity from system_context.py.

    Current structure:

        context["apt"]["activity_found"]
    """

    nested_value = _get_nested(
        system_context,
        "apt",
        "activity_found",
        default=None,
    )

    if nested_value is not None:
        return _bool_value(nested_value)

    # Backward compatibility.
    return _bool_context(
        system_context,
        "apt_activity",
    )


def _extract_journal_activity(
    system_context: Any,
) -> tuple[bool, bool, bool]:
    """
    Extract journal activity from the REAL structure produced by
    system_context.py.

    Returns:

        (
            journal_package_activity,
            journal_boot_activity,
            journal_kernel_activity
        )
    """

    journal = _get_nested(
        system_context,
        "journal",
        default={},
    )

    if not isinstance(journal, dict):
        journal = {}

    events = journal.get(
        "events",
        [],
    )

    if not isinstance(events, list):
        events = []

    text_events = [
        str(event).lower()
        for event in events
    ]

    package_activity = any(
        keyword in text
        for text in text_events
        for keyword in (
            "apt",
            "dpkg",
            "package",
        )
    )

    boot_activity = any(
        keyword in text
        for text in text_events
        for keyword in (
            "boot",
            "grub",
            "initramfs",
            "initrd",
        )
    )

    kernel_activity = any(
        keyword in text
        for text in text_events
        for keyword in (
            "kernel",
            "linux-image",
            "linux-headers",
            "initramfs",
            "initrd",
        )
    )

    return (
        package_activity,
        boot_activity,
        kernel_activity,
    )


def _extract_kernel_package_activity(
    system_context: Any,
) -> bool:
    """
    Determine whether kernel-related package activity exists.

    Current system_context.py stores raw DPKG/APT events.

    Therefore this function derives kernel package activity by
    searching those real events.
    """

    kernel_keywords = (
        "linux-image",
        "linux-headers",
        "linux-modules",
        "linux-kernel",
        "linux-base",
        "kernel",
        "initramfs",
        "initrd",
    )

    dpkg_events = _get_nested(
        system_context,
        "dpkg",
        "events",
        default=[],
    )

    apt_events = _get_nested(
        system_context,
        "apt",
        "events",
        default=[],
    )

    all_events: list[str] = []

    if isinstance(dpkg_events, list):
        all_events.extend(
            str(event).lower()
            for event in dpkg_events
        )

    if isinstance(apt_events, list):
        all_events.extend(
            str(event).lower()
            for event in apt_events
        )

    # Backward compatibility with a future/older flat context.
    if not all_events:

        flat_value = _context_value(
            system_context,
            "kernel_related_package_activity",
            "kernel_package_activity",
            default=False,
        )

        if flat_value:
            return True

    return any(
        keyword in event
        for event in all_events
        for keyword in kernel_keywords
    )


def _extract_current_boot_session(
    event: SecurityEvent,
    system_context: Any,
) -> bool:
    """
    Determine whether the event occurred during the current boot session.

    Uses system_context["boot"]["boot_time"].

    If the event timestamp is newer than boot_time, the event belongs
    to the current boot session.

    This is stronger than merely checking whether boot information
    exists.
    """

    boot_time_text = _get_nested(
        system_context,
        "boot",
        "boot_time",
        default=None,
    )

    if not boot_time_text:
        return False

    try:

        boot_time = datetime.fromisoformat(
            str(boot_time_text)
        )

        event_time = event.timestamp

        # Normalize timezone handling.
        if boot_time.tzinfo is None:
            boot_time = boot_time.replace(
                tzinfo=event_time.tzinfo
            )

        if event_time.tzinfo is None:
            event_time = event_time.replace(
                tzinfo=boot_time.tzinfo
            )

        return event_time >= boot_time

    except (
        ValueError,
        TypeError,
    ):

        return False


# ============================================================================
# PER-EVENT FEATURE VECTOR
# ============================================================================

@dataclass
class EventFeatures:
    """
    Feature vector for one BootGuard event.

    All fields are simple Python values so the object can easily be
    converted to JSON, CSV, pandas DataFrame or NumPy arrays.
    """

    # ------------------------------------------------------------------
    # Identity
    # ------------------------------------------------------------------

    event_id: str
    timestamp_iso: str

    # ------------------------------------------------------------------
    # Temporal features
    # ------------------------------------------------------------------

    hour: int
    day_of_week: int
    day_of_week_name: str

    seconds_since_previous_event: float = -1.0

    # ------------------------------------------------------------------
    # Filesystem operation
    # ------------------------------------------------------------------

    event_type: str = ""

    inotify_ops: str = ""

    has_create: bool = False
    has_modify: bool = False
    has_close_write: bool = False
    has_delete: bool = False
    has_move: bool = False
    has_attrib: bool = False

    # ------------------------------------------------------------------
    # Path features
    # ------------------------------------------------------------------

    path: str = ""
    component: str = "UNKNOWN"
    is_protected_file: bool = False

    # ------------------------------------------------------------------
    # Integrity features
    # ------------------------------------------------------------------

    integrity_status: str = ""

    has_hash_change: bool = False

    expected_sha256: Optional[str] = None
    actual_sha256: Optional[str] = None

    # ------------------------------------------------------------------
    # Risk
    # ------------------------------------------------------------------

    risk: str = "UNKNOWN"
    risk_score: int = 0

    # ------------------------------------------------------------------
    # Frequency context
    # ------------------------------------------------------------------

    file_event_count: int = 0
    file_modify_count: int = 0

    burst_flag: bool = False
    burst_event_count: int = 0

    # ------------------------------------------------------------------
    # Phase 2 correlation features
    # ------------------------------------------------------------------

    correlated_path_activity: bool = False

    package_activity_context: bool = False

    dpkg_activity: bool = False

    apt_activity: bool = False

    kernel_package_activity: bool = False

    journal_package_activity: bool = False

    journal_boot_activity: bool = False

    journal_kernel_activity: bool = False

    current_boot_session: bool = False

    # ------------------------------------------------------------------
    # Package ownership
    # ------------------------------------------------------------------

    package_managed: bool = False

    package_name: Optional[str] = None

    # ------------------------------------------------------------------
    # Correlation classification
    # ------------------------------------------------------------------

    correlation_classification: str = "UNKNOWN"

    correlation_confidence: str = "LOW"

    # ------------------------------------------------------------------
    # Derived security indicators
    # ------------------------------------------------------------------

    suspicious_activity_score: int = 0

    protected_modification: bool = False

    untracked_protected_file: bool = False

    modification_without_expected_hash: bool = False


# ============================================================================
# AGGREGATE FEATURE VECTOR
# ============================================================================

@dataclass
class AggregateFeatures:
    """
    Aggregate behavioral features across a set of events.
    """

    total_events: int = 0

    # Integrity distribution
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
    count_unknown_risk: int = 0

    # Inotify operations
    count_create: int = 0
    count_modify: int = 0
    count_delete: int = 0
    count_move: int = 0
    count_attrib: int = 0
    count_close_write: int = 0
    count_overflow: int = 0

    # Event types
    event_type_counts: dict[str, int] = field(
        default_factory=dict
    )

    # Components
    component_counts: dict[str, int] = field(
        default_factory=dict
    )

    # Temporal
    hour_distribution: dict[int, int] = field(
        default_factory=dict
    )

    day_distribution: dict[int, int] = field(
        default_factory=dict
    )

    # Path frequency
    path_event_counts: dict[str, int] = field(
        default_factory=dict
    )

    path_modify_counts: dict[str, int] = field(
        default_factory=dict
    )

    # Uniqueness
    unique_paths: int = 0
    unique_components: int = 0

    # Protected files
    protected_file_events: int = 0
    protected_file_modifications: int = 0

    # Phase 2 context counts
    events_with_dpkg_context: int = 0
    events_with_apt_context: int = 0
    events_with_kernel_package_context: int = 0
    events_with_journal_package_context: int = 0
    events_with_journal_boot_context: int = 0
    events_with_journal_kernel_context: int = 0

    # Correlation
    correlated_events: int = 0
    burst_events: int = 0

    # Correlation classification counts
    expected_events: int = 0
    unknown_events: int = 0
    unexpected_events: int = 0

    # Derived security indicators
    suspicious_events: int = 0
    protected_untracked_events: int = 0
    protected_modified_events: int = 0

    # Analysis window
    earliest_event: Optional[str] = None
    latest_event: Optional[str] = None


# ============================================================================
# BURST PARAMETERS
# ============================================================================

BURST_WINDOW_SECONDS = 60
BURST_THRESHOLD = 5


def _context_for_event(event: SecurityEvent, system_context: Any) -> Any:
    """Return context belonging to *event*, never an unrelated event's data."""
    if not isinstance(system_context, dict):
        return system_context

    contexts = system_context.get("by_event_id")
    if not isinstance(contexts, dict):
        return system_context

    event_id = str(getattr(event, "event_id", "") or "")
    return contexts.get(event_id, {})


# ============================================================================
# PACKAGE CONTEXT
# ============================================================================

def _event_has_package_context(
    event: SecurityEvent,
    system_context: Any,
) -> tuple[
    bool,
    bool,
    bool,
    bool,
]:
    """
    Determine package-management context.

    Returns:

        (
            dpkg_active,
            apt_active,
            kernel_package_active,
            journal_package_active,
        )

    IMPORTANT:

        The current system_context.py structure is nested:

            context["dpkg"]["activity_found"]
            context["apt"]["activity_found"]
            context["journal"]["events"]

        Therefore we explicitly read that structure.

    These values represent contextual evidence.

    They do NOT prove exact causality.
    """

    del event

    dpkg_active = _extract_dpkg_activity(
        system_context
    )

    apt_active = _extract_apt_activity(
        system_context
    )

    kernel_package_active = (
        _extract_kernel_package_activity(
            system_context
        )
    )

    (
        journal_package_active,
        _journal_boot,
        _journal_kernel,
    ) = _extract_journal_activity(
        system_context
    )

    return (
        dpkg_active,
        apt_active,
        kernel_package_active,
        journal_package_active,
    )


# ============================================================================
# CORRELATION CONTEXT
# ============================================================================

def _extract_correlation_context(
    event: SecurityEvent,
    system_context: Any,
) -> dict[str, Any]:
    """
    Extract correlation information.

    This function intentionally imports event_correlation lazily.

    That avoids creating a hard import cycle if event_correlation.py
    imports feature_engine.py in the future.
    """

    try:

        from event_correlation import correlate_event

        correlation = correlate_event(
            {
                "path": event.path,
                "status": event.integrity_status,
                "events": event.events,
                "risk": {
                    "level": event.risk,
                    "score": event.risk_score,
                },
            },
            system_context,
        )

        return {
            "classification": correlation.get(
                "classification",
                "UNKNOWN",
            ),
            "confidence": correlation.get(
                "confidence",
                "LOW",
            ),
        }

    except Exception as exc:

        logger.debug(
            "Correlation unavailable: %s",
            exc,
        )

        return {
            "classification": "UNKNOWN",
            "confidence": "LOW",
        }


# ============================================================================
# SUSPICION SCORE
# ============================================================================

def calculate_suspicious_activity_score(
    *,
    risk_score: int,
    is_protected_file: bool,
    integrity_status: str,
    burst_flag: bool,
    correlated_path_activity: bool,
    package_activity_context: bool,
    journal_boot_activity: bool,
    journal_kernel_activity: bool,
) -> int:
    """
    Calculate a deterministic Phase 2 feature score.

    IMPORTANT:

        This is NOT the final BootGuard risk engine.

        It is an ML/anomaly feature.

        Final security decisions remain elsewhere.
    """

    score = max(
        0,
        min(
            100,
            int(risk_score),
        ),
    )

    if is_protected_file:
        score += 10

    if integrity_status == "MODIFIED":

        score += 20

    elif integrity_status == "MISSING":

        score += 30

    elif integrity_status == "HASH_ERROR":

        score += 25

    elif (
        integrity_status == "UNTRACKED"
        and is_protected_file
    ):

        score += 20

    if burst_flag:
        score += 10

    if correlated_path_activity:
        score += 10

    # Package activity can explain legitimate kernel/initrd changes.
    if (
        package_activity_context
        and integrity_status == "MODIFIED"
    ):

        score -= 10

    if (
        journal_boot_activity
        and is_protected_file
    ):

        score += 5

    if (
        journal_kernel_activity
        and integrity_status == "MODIFIED"
    ):

        score += 5

    return max(
        0,
        min(
            100,
            score,
        ),
    )


# ============================================================================
# SINGLE EVENT EXTRACTION
# ============================================================================

def extract_single_event_features(
    event: SecurityEvent,
    *,
    system_context: Any = None,
    previous_event: Optional[SecurityEvent] = None,
) -> EventFeatures:
    """
    Extract static + Phase 2 context features from one event.
    """

    # An analysis batch may contain an envelope of per-event contexts.  Resolve
    # it here, before every contextual feature is derived.
    system_context = _context_for_event(event, system_context)

    ops = set(
        event.events
    )

    component = classify_component(
        event.path
    )

    protected = is_protected(
        event.path
    )

    timestamp = event.timestamp

    day_names = [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
    ]

    dow = timestamp.weekday()

    # ------------------------------------------------------------------
    # Temporal context
    # ------------------------------------------------------------------

    seconds_since_previous = -1.0

    if previous_event is not None:

        seconds_since_previous = max(
            0.0,
            (
                timestamp
                - previous_event.timestamp
            ).total_seconds(),
        )

    # ------------------------------------------------------------------
    # System context
    # ------------------------------------------------------------------

    (
        dpkg_activity,
        apt_activity,
        kernel_package_activity,
        journal_package_activity,
    ) = _event_has_package_context(
        event,
        system_context,
    )

    (
        extracted_journal_package,
        journal_boot_activity,
        journal_kernel_activity,
    ) = _extract_journal_activity(
        system_context
    )

    # Prefer direct journal extraction.
    journal_package_activity = (
        journal_package_activity
        or extracted_journal_package
    )

    # ------------------------------------------------------------------
    # Boot session
    # ------------------------------------------------------------------

    current_boot_session = (
        _extract_current_boot_session(
            event,
            system_context,
        )
    )

    # ------------------------------------------------------------------
    # Package ownership
    # ------------------------------------------------------------------

    package_owner = _get_nested(
        system_context,
        "package_owner",
        default={},
    )

    if not isinstance(
        package_owner,
        dict,
    ):
        package_owner = {}

    package_managed = _bool_value(
        package_owner.get(
            "owned",
            False,
        )
    )

    package_name = package_owner.get(
        "package"
    )

    # ------------------------------------------------------------------
    # Package context
    # ------------------------------------------------------------------

    package_context = (
        dpkg_activity
        or apt_activity
        or kernel_package_activity
        or journal_package_activity
    )

    # ------------------------------------------------------------------
    # Derived indicators
    # ------------------------------------------------------------------

    protected_modification = (
        protected
        and event.integrity_status == "MODIFIED"
    )

    untracked_protected = (
        protected
        and event.integrity_status == "UNTRACKED"
    )

    modification_without_expected_hash = (
        event.integrity_status == "MODIFIED"
        and not event.expected_sha256
    )

    # ------------------------------------------------------------------
    # Correlation
    # ------------------------------------------------------------------

    correlation = _extract_correlation_context(
        event,
        system_context,
    )

    correlation_classification = (
        correlation["classification"]
    )

    correlation_confidence = (
        correlation["confidence"]
    )

    # ------------------------------------------------------------------
    # Initial suspicion score
    # ------------------------------------------------------------------

    score = calculate_suspicious_activity_score(
        risk_score=event.risk_score,
        is_protected_file=protected,
        integrity_status=event.integrity_status,
        burst_flag=False,
        correlated_path_activity=False,
        package_activity_context=package_context,
        journal_boot_activity=journal_boot_activity,
        journal_kernel_activity=journal_kernel_activity,
    )

    return EventFeatures(

        event_id=event.event_id or "",

        timestamp_iso=timestamp.isoformat(),

        hour=timestamp.hour,

        day_of_week=dow,

        day_of_week_name=day_names[dow],

        seconds_since_previous_event=(
            seconds_since_previous
        ),

        event_type=event.event_type,

        inotify_ops=",".join(
            sorted(event.events)
        ),

        has_create=(
            "CREATE" in ops
        ),

        has_modify=(
            "MODIFY" in ops
        ),

        has_close_write=(
            "CLOSE_WRITE" in ops
        ),

        has_delete=(
            "DELETE" in ops
            or "DELETE_SELF" in ops
        ),

        has_move=(
            "MOVED_FROM" in ops
            or "MOVED_TO" in ops
            or "MOVE_SELF" in ops
        ),

        has_attrib=(
            "ATTRIB" in ops
        ),

        path=event.path,

        component=component,

        is_protected_file=protected,

        integrity_status=(
            event.integrity_status
        ),

        has_hash_change=(
            event.integrity_status
            == "MODIFIED"
        ),

        expected_sha256=(
            event.expected_sha256
        ),

        actual_sha256=(
            event.actual_sha256
        ),

        risk=event.risk,

        risk_score=event.risk_score,

        package_activity_context=(
            package_context
        ),

        dpkg_activity=(
            dpkg_activity
        ),

        apt_activity=(
            apt_activity
        ),

        kernel_package_activity=(
            kernel_package_activity
        ),

        journal_package_activity=(
            journal_package_activity
        ),

        journal_boot_activity=(
            journal_boot_activity
        ),

        journal_kernel_activity=(
            journal_kernel_activity
        ),

        current_boot_session=(
            current_boot_session
        ),

        package_managed=(
            package_managed
        ),

        package_name=(
            package_name
        ),

        correlation_classification=(
            correlation_classification
        ),

        correlation_confidence=(
            correlation_confidence
        ),

        suspicious_activity_score=(
            score
        ),

        protected_modification=(
            protected_modification
        ),

        untracked_protected_file=(
            untracked_protected
        ),

        modification_without_expected_hash=(
            modification_without_expected_hash
        ),
    )


# ============================================================================
# CONTEXT-AWARE FEATURE EXTRACTION
# ============================================================================

def extract_features_with_context(
    events: list[SecurityEvent],
    burst_window: int = BURST_WINDOW_SECONDS,
    burst_threshold: int = BURST_THRESHOLD,
    system_context: Any = None,
) -> list[EventFeatures]:
    """
    Extract per-event Phase 2 features.

    Processing:

        1. Sort events chronologically.
        2. Calculate temporal context.
        3. Track per-path frequency.
        4. Detect bursts.
        5. Detect repeated/correlated path activity.
        6. Add package/journal/boot context.
        7. Add correlation classification.
        8. Calculate derived suspicion features.

    Returns:

        List[EventFeatures]
    """

    if not events:
        return []

    sorted_events = sorted(
        events,
        key=lambda e: e.timestamp,
    )

    path_event_count: Counter[str] = Counter()

    path_modify_count: Counter[str] = Counter()

    path_timestamps: defaultdict[
        str,
        list[datetime],
    ] = defaultdict(list)

    result: list[EventFeatures] = []

    previous_event: Optional[
        SecurityEvent
    ] = None

    for event in sorted_events:

        ef = extract_single_event_features(
            event,
            system_context=system_context,
            previous_event=previous_event,
        )

        # --------------------------------------------------------------
        # Running path counts
        # --------------------------------------------------------------

        path = event.path

        path_event_count[path] += 1

        if event.integrity_status == "MODIFIED":
            path_modify_count[path] += 1

        ef.file_event_count = (
            path_event_count[path]
        )

        ef.file_modify_count = (
            path_modify_count[path]
        )

        # --------------------------------------------------------------
        # Burst detection
        # --------------------------------------------------------------

        path_timestamps[path].append(
            event.timestamp
        )

        window_start = (
            event.timestamp
            - timedelta(
                seconds=burst_window
            )
        )

        path_timestamps[path] = [
            timestamp
            for timestamp in path_timestamps[path]
            if timestamp >= window_start
        ]

        burst_count = len(
            path_timestamps[path]
        )

        ef.burst_event_count = (
            burst_count
        )

        ef.burst_flag = (
            burst_count >= burst_threshold
        )

        # --------------------------------------------------------------
        # Correlated path activity
        # --------------------------------------------------------------

        ef.correlated_path_activity = (
            path_event_count[path] >= 2
        )

        # --------------------------------------------------------------
        # Recalculate suspicion score
        # --------------------------------------------------------------

        ef.suspicious_activity_score = (
            calculate_suspicious_activity_score(
                risk_score=ef.risk_score,

                is_protected_file=(
                    ef.is_protected_file
                ),

                integrity_status=(
                    ef.integrity_status
                ),

                burst_flag=(
                    ef.burst_flag
                ),

                correlated_path_activity=(
                    ef.correlated_path_activity
                ),

                package_activity_context=(
                    ef.package_activity_context
                ),

                journal_boot_activity=(
                    ef.journal_boot_activity
                ),

                journal_kernel_activity=(
                    ef.journal_kernel_activity
                ),
            )
        )

        result.append(
            ef
        )

        previous_event = event

    return result


# ============================================================================
# AGGREGATE FEATURES
# ============================================================================

def compute_aggregate(
    events: list[SecurityEvent],
    event_features: Optional[
        list[EventFeatures]
    ] = None,
) -> AggregateFeatures:
    """
    Compute aggregate behavioral statistics.

    The raw SecurityEvent list remains the primary input for
    backward compatibility.

    Optional EventFeatures can be supplied to include Phase 2
    context statistics.
    """

    agg = AggregateFeatures(
        total_events=len(events)
    )

    if not events:
        return agg

    path_events: Counter[str] = Counter()

    path_modifies: Counter[str] = Counter()

    component_counter: Counter[str] = Counter()

    hour_counter: Counter[int] = Counter()

    dow_counter: Counter[int] = Counter()

    event_type_counter: Counter[str] = Counter()

    earliest: Optional[datetime] = None

    latest: Optional[datetime] = None

    # --------------------------------------------------------------
    # Process events
    # --------------------------------------------------------------

    for event in events:

        # ----------------------------------------------------------
        # Integrity
        # ----------------------------------------------------------

        status = event.integrity_status

        if status == "UNCHANGED":
            agg.count_unchanged += 1

        elif status == "MODIFIED":
            agg.count_modified += 1

        elif status == "MISSING":
            agg.count_missing += 1

        elif status == "UNTRACKED":
            agg.count_untracked += 1

        elif status == "HASH_ERROR":
            agg.count_hash_error += 1

        # ----------------------------------------------------------
        # Risk
        # ----------------------------------------------------------

        risk = event.risk

        if risk == "CRITICAL":
            agg.count_critical += 1

        elif risk == "HIGH":
            agg.count_high += 1

        elif risk == "MEDIUM":
            agg.count_medium += 1

        elif risk == "LOW":
            agg.count_low += 1

        else:
            agg.count_unknown_risk += 1

        # ----------------------------------------------------------
        # Event type
        # ----------------------------------------------------------

        event_type_counter[
            event.event_type
        ] += 1

        # ----------------------------------------------------------
        # Inotify operations
        # ----------------------------------------------------------

        ops = set(
            event.events
        )

        if "CREATE" in ops:
            agg.count_create += 1

        if "MODIFY" in ops:
            agg.count_modify += 1

        if (
            "DELETE" in ops
            or "DELETE_SELF" in ops
        ):
            agg.count_delete += 1

        if (
            "MOVED_FROM" in ops
            or "MOVED_TO" in ops
            or "MOVE_SELF" in ops
        ):
            agg.count_move += 1

        if "ATTRIB" in ops:
            agg.count_attrib += 1

        if "CLOSE_WRITE" in ops:
            agg.count_close_write += 1

        if "Q_OVERFLOW" in ops:
            agg.count_overflow += 1

        # ----------------------------------------------------------
        # Component
        # ----------------------------------------------------------

        component = classify_component(
            event.path
        )

        component_counter[
            component
        ] += 1

        # ----------------------------------------------------------
        # Temporal
        # ----------------------------------------------------------

        hour_counter[
            event.timestamp.hour
        ] += 1

        dow_counter[
            event.timestamp.weekday()
        ] += 1

        # ----------------------------------------------------------
        # Path frequency
        # ----------------------------------------------------------

        path_events[
            event.path
        ] += 1

        if status == "MODIFIED":

            path_modifies[
                event.path
            ] += 1

        # ----------------------------------------------------------
        # Protected files
        # ----------------------------------------------------------

        if is_protected(
            event.path
        ):

            agg.protected_file_events += 1

            if status == "MODIFIED":

                agg.protected_file_modifications += 1

        # ----------------------------------------------------------
        # Time window
        # ----------------------------------------------------------

        if (
            earliest is None
            or event.timestamp < earliest
        ):

            earliest = event.timestamp

        if (
            latest is None
            or event.timestamp > latest
        ):

            latest = event.timestamp

    # --------------------------------------------------------------
    # Finalise dictionaries
    # --------------------------------------------------------------

    agg.event_type_counts = dict(
        event_type_counter
    )

    agg.component_counts = dict(
        component_counter
    )

    agg.hour_distribution = dict(
        hour_counter
    )

    agg.day_distribution = dict(
        dow_counter
    )

    agg.path_event_counts = dict(
        path_events
    )

    agg.path_modify_counts = dict(
        path_modifies
    )

    agg.unique_paths = len(
        path_events
    )

    agg.unique_components = len(
        component_counter
    )

    agg.earliest_event = (
        earliest.isoformat()
        if earliest
        else None
    )

    agg.latest_event = (
        latest.isoformat()
        if latest
        else None
    )

    # --------------------------------------------------------------
    # Correlation approximation from raw events
    # --------------------------------------------------------------

    repeated_paths = sum(
        1
        for count in path_events.values()
        if count >= 2
    )

    agg.correlated_events = (
        repeated_paths
    )

    agg.burst_events = sum(
        max(
            0,
            count - 1,
        )
        for count in path_events.values()
        if count >= BURST_THRESHOLD
    )

    # --------------------------------------------------------------
    # Suspicious aggregate indicators
    # --------------------------------------------------------------

    agg.protected_modified_events = (
        agg.protected_file_modifications
    )

    agg.protected_untracked_events = sum(
        1
        for event in events
        if (
            is_protected(event.path)
            and event.integrity_status
            == "UNTRACKED"
        )
    )

    agg.suspicious_events = sum(
        1
        for event in events
        if (
            event.integrity_status
            in {
                "MODIFIED",
                "MISSING",
                "HASH_ERROR",
            }
            or event.risk
            in {
                "HIGH",
                "CRITICAL",
            }
        )
    )

    # --------------------------------------------------------------
    # Phase 2 EventFeatures statistics
    # --------------------------------------------------------------

    if event_features:

        for feature in event_features:

            if feature.dpkg_activity:
                agg.events_with_dpkg_context += 1

            if feature.apt_activity:
                agg.events_with_apt_context += 1

            if feature.kernel_package_activity:
                agg.events_with_kernel_package_context += 1

            if feature.journal_package_activity:
                agg.events_with_journal_package_context += 1

            if feature.journal_boot_activity:
                agg.events_with_journal_boot_context += 1

            if feature.journal_kernel_activity:
                agg.events_with_journal_kernel_context += 1

            if feature.correlated_path_activity:
                agg.correlated_events += 1

            if feature.burst_flag:
                agg.burst_events += 1

            classification = (
                feature.correlation_classification
            )

            if classification == "EXPECTED":

                agg.expected_events += 1

            elif classification == "UNKNOWN":

                agg.unknown_events += 1

            elif classification == "UNEXPECTED":

                agg.unexpected_events += 1

    return agg


# ============================================================================
# FEATURE SERIALISATION
# ============================================================================

def event_features_to_dict(
    features: EventFeatures,
) -> dict[str, Any]:
    """
    Convert EventFeatures into a plain dictionary.
    """

    return {
        key: value
        for key, value in vars(features).items()
    }


def aggregate_features_to_dict(
    features: AggregateFeatures,
) -> dict[str, Any]:
    """
    Convert AggregateFeatures into a plain dictionary.
    """

    return {
        key: value
        for key, value in vars(features).items()
    }


def features_to_records(
    features: list[EventFeatures],
) -> list[dict[str, Any]]:
    """
    Convert EventFeatures into JSON/CSV-friendly records.
    """

    return [
        event_features_to_dict(feature)
        for feature in features
    ]


# ============================================================================
# COMPATIBILITY ALIASES
# ============================================================================

extract_features = (
    extract_features_with_context
)


# ============================================================================
# SELF TEST
# ============================================================================

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    print("=" * 70)
    print("BootGuard Feature Engine")
    print("Phase 2")
    print("=" * 70)

    print()

    print("Module loaded successfully.")

    print()

    print("Available functions:")

    print("  classify_component()")

    print("  is_protected()")

    print("  extract_single_event_features()")

    print("  extract_features_with_context()")

    print("  compute_aggregate()")

    print("  event_features_to_dict()")

    print("  aggregate_features_to_dict()")

    print("  features_to_records()")

    print()

    print("Phase 2 feature engine ready.")
