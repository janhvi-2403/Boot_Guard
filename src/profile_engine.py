
#!/usr/bin/env python3
"""
BootGuard Behavioral Profile Engine
=====================================

Phase 2
-------

Creates and manages the behavioral profile that describes "normal"
BootGuard behavior.

The profile combines:

    1. Boot-integrity event behavior
    2. Filesystem activity
    3. Temporal behavior
    4. Path/component behavior
    5. Risk/integrity distributions
    6. System context observed during profiling

Design principles:
    - The profile is EXPLICITLY created from a selected observation window.
    - BootGuard does NOT automatically decide that historical events are safe.
    - Real events from events.jsonl are used.
    - System context is collected from the real BOSS Linux system.
    - The profile is stored at:
          /var/lib/bootguard/behavior_profile.json
    - Existing profiles are versioned.
    - Profile writes are atomic.

Usage:

    sudo python3 profile_engine.py create

    sudo python3 profile_engine.py create \
        --since 2026-08-30T10:00:00+00:00

    sudo python3 profile_engine.py create \
        --since 2026-08-30T10:00:00+00:00 \
        --until 2026-08-30T18:00:00+00:00

    python3 profile_engine.py show
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from event_loader import EVENT_LOG, load_events
from feature_engine import (
    BURST_THRESHOLD,
    BURST_WINDOW_SECONDS,
    compute_aggregate,
)

# Phase 2 system-context collector
try:
    from system_context import collect_context
except ImportError:
    collect_context = None


logger = logging.getLogger("bootguard.profile_engine")


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PROFILE_FILE = Path("/var/lib/bootguard/behavior_profile.json")

# Phase 2 profile schema
PROFILE_SCHEMA_VERSION = 2

# A component/path seen <= this number of times is considered rare.
RARE_THRESHOLD = 2


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------

def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """
    Convert a datetime to timezone-aware UTC.

    If the datetime is naive, UTC is assumed.
    """
    if dt is None:
        return None

    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)

    return dt.astimezone(timezone.utc)


def _parse_datetime(value: Optional[str]) -> Optional[datetime]:
    """
    Parse ISO-8601 datetime safely.

    Supports:
        2026-08-30T10:00:00
        2026-08-30T10:00:00+00:00
        2026-08-30T10:00:00Z
    """
    if not value:
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return _ensure_utc(parsed)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# System context
# ---------------------------------------------------------------------------

def collect_profile_system_context() -> dict:
    """
    Collect the real system context at profile creation time.

    system_context.py is a Phase 2 module. If it is unavailable or fails,
    profile creation is not aborted. Instead, a minimal context object is
    stored so that the profile remains usable.
    """
    if collect_context is None:
        logger.warning(
            "system_context.py could not be imported. "
            "Creating profile without live system context."
        )

        return {
            "available": False,
            "collection_error": "system_context module unavailable",
        }

    try:
        # This is inventory metadata for the profile, not evidence for a
        # historical event. Per-event correlation is performed during analyze.
        context = collect_context()

        if isinstance(context, dict):
            return {
                "available": True,
                "data": context,
            }

        logger.warning(
            "system_context collector returned unexpected type: %s",
            type(context).__name__,
        )

        return {
            "available": False,
            "collection_error": "collector returned non-dict result",
        }

    except Exception as exc:
        logger.exception("System context collection failed.")

        return {
            "available": False,
            "collection_error": str(exc),
        }


# ---------------------------------------------------------------------------
# Profile building
# ---------------------------------------------------------------------------

def build_profile(
    events_path: Path = EVENT_LOG,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
) -> dict:
    """
    Build a behavioral profile from events within a selected time window.

    The event window is explicitly selected by the administrator.

    Args:
        events_path:
            Path to events.jsonl.

        since:
            Start of observation window, inclusive.

        until:
            End of observation window, exclusive.

    Returns:
        Dictionary ready for JSON serialization.

    Raises:
        ValueError:
            If no events are found.
    """

    since = _ensure_utc(since)
    until = _ensure_utc(until)

    # ------------------------------------------------------------------
    # Load real BootGuard events
    # ------------------------------------------------------------------

    events, malformed = load_events(
        events_path,
        since=since,
        until=until,
    )

    if not events:
        raise ValueError(
            "No events found in the specified window.\n"
            "BootGuard will not automatically create a normal profile "
            "from zero events.\n"
            "Run the real BootGuard monitor first and collect normal "
            "system activity before creating the profile."
        )

    if malformed:
        logger.warning(
            "%d malformed event lines were skipped during profile creation.",
            malformed,
        )

    # ------------------------------------------------------------------
    # Aggregate event behavior
    # ------------------------------------------------------------------

    agg = compute_aggregate(events)

    total = agg.total_events

    # ------------------------------------------------------------------
    # Event type distribution
    # ------------------------------------------------------------------

    event_type_counter: Counter[str] = Counter(
        event.event_type for event in events
    )

    # ------------------------------------------------------------------
    # Source distribution
    # ------------------------------------------------------------------

    source_counter: Counter[str] = Counter(
        event.source for event in events
    )

    # ------------------------------------------------------------------
    # Schema distribution
    # ------------------------------------------------------------------

    schema_counter: Counter[str] = Counter(
        str(event.schema_version) for event in events
    )

    # ------------------------------------------------------------------
    # Protected-file rate
    # ------------------------------------------------------------------

    protected_rate = (
        round(agg.protected_file_events / total, 4)
        if total > 0
        else 0.0
    )

    # ------------------------------------------------------------------
    # Modification rate
    # ------------------------------------------------------------------

    modification_rate = (
        round(agg.count_modified / total, 4)
        if total > 0
        else 0.0
    )

    # ------------------------------------------------------------------
    # Missing rate
    # ------------------------------------------------------------------

    missing_rate = (
        round(agg.count_missing / total, 4)
        if total > 0
        else 0.0
    )

    # ------------------------------------------------------------------
    # Untracked rate
    # ------------------------------------------------------------------

    untracked_rate = (
        round(agg.count_untracked / total, 4)
        if total > 0
        else 0.0
    )

    # ------------------------------------------------------------------
    # High/critical risk rate
    # ------------------------------------------------------------------

    high_risk_rate = (
        round(
            (agg.count_high + agg.count_critical) / total,
            4,
        )
        if total > 0
        else 0.0
    )

    # ------------------------------------------------------------------
    # Rare components
    # ------------------------------------------------------------------

    rare_components = sorted(
        comp
        for comp, count in agg.component_counts.items()
        if count <= RARE_THRESHOLD
    )

    # ------------------------------------------------------------------
    # Rare paths
    # ------------------------------------------------------------------

    rare_paths = sorted(
        path
        for path, count in agg.path_event_counts.items()
        if count <= RARE_THRESHOLD
    )

    # ------------------------------------------------------------------
    # Protected path statistics
    # ------------------------------------------------------------------

    protected_paths = {
        path: count
        for path, count in agg.path_event_counts.items()
        if path.startswith("/boot/")
        and (
            path == "/boot/grub/grub.cfg"
            or path.startswith("/boot/vmlinuz-")
            or path.startswith("/boot/initrd.img-")
            or path.startswith("/boot/System.map-")
            or path.startswith("/boot/config-")
        )
    }

    # ------------------------------------------------------------------
    # System context
    # ------------------------------------------------------------------

    logger.info("Collecting live BOSS Linux system context...")

    system_context = collect_profile_system_context()

    # ------------------------------------------------------------------
    # Analysis period
    # ------------------------------------------------------------------

    analysis_start = agg.earliest_event
    analysis_end = agg.latest_event

    # ------------------------------------------------------------------
    # Creation timestamp
    # ------------------------------------------------------------------

    now = datetime.now(timezone.utc).isoformat()

    # ------------------------------------------------------------------
    # Build Phase 2 profile
    # ------------------------------------------------------------------

    profile: dict = {
        # --------------------------------------------------------------
        # Profile identity
        # --------------------------------------------------------------

        "schema_version": PROFILE_SCHEMA_VERSION,
        "profile_version": 1,

        "created_at": now,
        "updated_at": now,

        # --------------------------------------------------------------
        # Data provenance
        # --------------------------------------------------------------

        "source": {
            "event_log": str(events_path),
            "real_events_only": True,
            "synthetic_events_used": False,
            "malformed_events_skipped": malformed,
        },

        "source_event_count": total,

        # --------------------------------------------------------------
        # Observation window
        # --------------------------------------------------------------

        "analysis_period": {
            "start": analysis_start,
            "end": analysis_end,
            "requested_since": (
                since.isoformat()
                if since is not None
                else None
            ),
            "requested_until": (
                until.isoformat()
                if until is not None
                else None
            ),
        },

        # --------------------------------------------------------------
        # Event distributions
        # --------------------------------------------------------------

        "event_type_distribution": dict(
            sorted(event_type_counter.items())
        ),

        "source_distribution": dict(
            sorted(source_counter.items())
        ),

        "schema_version_distribution": dict(
            sorted(schema_counter.items())
        ),

        # --------------------------------------------------------------
        # Integrity distribution
        # --------------------------------------------------------------

        "status_distribution": {
            "UNCHANGED": agg.count_unchanged,
            "MODIFIED": agg.count_modified,
            "MISSING": agg.count_missing,
            "UNTRACKED": agg.count_untracked,
            "HASH_ERROR": agg.count_hash_error,
        },

        # --------------------------------------------------------------
        # Risk distribution
        # --------------------------------------------------------------

        "risk_distribution": {
            "CRITICAL": agg.count_critical,
            "HIGH": agg.count_high,
            "MEDIUM": agg.count_medium,
            "LOW": agg.count_low,
        },

        # --------------------------------------------------------------
        # Filesystem operation distribution
        # --------------------------------------------------------------

        "operation_distribution": {
            "CREATE": agg.count_create,
            "MODIFY": agg.count_modify,
            "DELETE": agg.count_delete,
            "MOVE": agg.count_move,
            "ATTRIB": agg.count_attrib,
            "CLOSE_WRITE": agg.count_close_write,
            "Q_OVERFLOW": agg.count_overflow,
        },

        # --------------------------------------------------------------
        # Component behavior
        # --------------------------------------------------------------

        "component_distribution": dict(
            sorted(agg.component_counts.items())
        ),

        # --------------------------------------------------------------
        # Temporal behavior
        # --------------------------------------------------------------

        "hour_distribution": {
            str(k): v
            for k, v in sorted(agg.hour_distribution.items())
        },

        "day_distribution": {
            str(k): v
            for k, v in sorted(agg.day_distribution.items())
        },

        # --------------------------------------------------------------
        # Path behavior
        # --------------------------------------------------------------

        "path_event_counts": dict(
            sorted(agg.path_event_counts.items())
        ),

        "path_modify_counts": dict(
            sorted(agg.path_modify_counts.items())
        ),

        "unique_paths": agg.unique_paths,
        "unique_components": agg.unique_components,

        # --------------------------------------------------------------
        # Protected boot objects
        # --------------------------------------------------------------

        "protected_file_events": agg.protected_file_events,
        "protected_file_modifications": (
            agg.protected_file_modifications
        ),

        "protected_file_rate": protected_rate,

        "protected_paths_observed": protected_paths,

        # --------------------------------------------------------------
        # Behavioral rates
        # --------------------------------------------------------------

        "modification_rate": modification_rate,
        "missing_rate": missing_rate,
        "untracked_rate": untracked_rate,
        "high_risk_rate": high_risk_rate,

        # --------------------------------------------------------------
        # Rare behavior
        # --------------------------------------------------------------

        "rare_components": rare_components,
        "rare_paths": rare_paths,

        "rare_threshold": RARE_THRESHOLD,

        # --------------------------------------------------------------
        # Burst behavior
        # --------------------------------------------------------------

        "burst_window_seconds": BURST_WINDOW_SECONDS,
        "burst_threshold": BURST_THRESHOLD,

        # --------------------------------------------------------------
        # Phase 2 live system context
        # --------------------------------------------------------------

        "system_context": system_context,

        # --------------------------------------------------------------
        # Profile purpose
        # --------------------------------------------------------------

        "profile_policy": {
            "administrator_selected_window": True,
            "automatic_historical_classification": False,
            "real_system_observation": True,
            "used_for_anomaly_detection": True,
        },

        "note": (
            "This profile represents explicitly selected normal behavior "
            "observed during the administrator-selected observation window. "
            "BootGuard does not automatically classify historical events "
            "as safe. New events should be compared against this profile "
            "together with current system context."
        ),
    }

    return profile


# ---------------------------------------------------------------------------
# Profile loading
# ---------------------------------------------------------------------------

def load_profile(
    profile_path: Path = PROFILE_FILE,
) -> Optional[dict]:
    """
    Load the behavioral profile.

    Returns:
        Profile dictionary, or None if it does not exist.

    Raises:
        ValueError:
            If the profile exists but is invalid.
    """

    if not profile_path.exists():
        return None

    try:
        with profile_path.open(
            "r",
            encoding="utf-8",
        ) as fh:
            profile = json.load(fh)

    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Behavioral profile is not valid JSON: "
            f"{profile_path}\n"
            f"Detail: {exc}"
        ) from exc

    if not isinstance(profile, dict):
        raise ValueError(
            "Behavioral profile root must be a JSON object."
        )

    return profile


# ---------------------------------------------------------------------------
# Profile saving
# ---------------------------------------------------------------------------

def save_profile(
    profile: dict,
    profile_path: Path = PROFILE_FILE,
) -> None:
    """
    Write profile atomically.

    A temporary file is created in the same directory and then replaced
    using os.replace(), preventing partially written profiles.
    """

    profile_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    fd, tmp_path = tempfile.mkstemp(
        dir=profile_path.parent,
        prefix=".bootguard_profile_",
        suffix=".tmp",
    )

    try:
        with os.fdopen(
            fd,
            "w",
            encoding="utf-8",
        ) as fh:
            json.dump(
                profile,
                fh,
                indent=2,
                ensure_ascii=False,
            )
            fh.write("\n")

        os.replace(
            tmp_path,
            profile_path,
        )
        # A sudo-created profile remains readable by non-root operators using
        # the supported `profile show` command.
        try:
            os.chmod(profile_path, 0o644)
        except OSError:
            pass

    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

        raise


# ---------------------------------------------------------------------------
# Profile statistics
# ---------------------------------------------------------------------------

def _print_distribution(
    title: str,
    values: dict,
) -> None:
    """Print a formatted distribution."""

    print()
    print(f"  {title}:")

    if not values:
        print("    None")
        return

    for key, value in values.items():
        print(f"    {str(key):20} : {value}")


# ---------------------------------------------------------------------------
# CLI: create
# ---------------------------------------------------------------------------

def cmd_create(args) -> None:
    """Create a new behavioral profile."""

    since: Optional[datetime] = None
    until: Optional[datetime] = None

    # --------------------------------------------------------------
    # Parse --since
    # --------------------------------------------------------------

    if args.since:
        since = _parse_datetime(args.since)

        if since is None:
            logger.error(
                "Invalid --since datetime: %s",
                args.since,
            )
            sys.exit(1)

    # --------------------------------------------------------------
    # Parse --until
    # --------------------------------------------------------------

    if args.until:
        until = _parse_datetime(args.until)

        if until is None:
            logger.error(
                "Invalid --until datetime: %s",
                args.until,
            )
            sys.exit(1)

    # --------------------------------------------------------------
    # Validate window
    # --------------------------------------------------------------

    if since and until and since >= until:
        logger.error(
            "--since must be earlier than --until."
        )
        sys.exit(1)

    # --------------------------------------------------------------
    # Build profile
    # --------------------------------------------------------------

    try:
        profile = build_profile(
            events_path=args.log,
            since=since,
            until=until,
        )

    except ValueError as exc:
        logger.error("%s", exc)
        sys.exit(1)

    except PermissionError as exc:
        logger.error(
            "Permission denied while creating profile: %s",
            exc,
        )
        logger.error(
            "Try running with sudo."
        )
        sys.exit(1)

    # --------------------------------------------------------------
    # Version existing profile
    # --------------------------------------------------------------

    existing = load_profile()

    if existing:
        old_version = int(
            existing.get(
                "profile_version",
                1,
            )
        )

        profile["profile_version"] = old_version + 1

        logger.info(
            "Existing profile version %d detected.",
            old_version,
        )

        logger.info(
            "Creating profile version %d.",
            profile["profile_version"],
        )

    # --------------------------------------------------------------
    # Save
    # --------------------------------------------------------------

    try:
        save_profile(profile)

    except PermissionError:
        logger.error(
            "Permission denied writing %s.",
            PROFILE_FILE,
        )
        logger.error(
            "Run profile creation using sudo."
        )
        sys.exit(1)

    # --------------------------------------------------------------
    # Display summary
    # --------------------------------------------------------------

    print()
    print("=" * 68)
    print("  BootGuard Phase 2 Behavioral Profile")
    print("=" * 68)

    print(
        f"  Schema version       : "
        f"{profile['schema_version']}"
    )

    print(
        f"  Profile version      : "
        f"{profile['profile_version']}"
    )

    print(
        f"  Source events        : "
        f"{profile['source_event_count']}"
    )

    print(
        f"  Malformed skipped    : "
        f"{profile['source']['malformed_events_skipped']}"
    )

    period = profile["analysis_period"]

    print(
        f"  Analysis start       : "
        f"{period['start']}"
    )

    print(
        f"  Analysis end         : "
        f"{period['end']}"
    )

    print(
        f"  Modification rate    : "
        f"{profile['modification_rate']:.2%}"
    )

    print(
        f"  Missing rate         : "
        f"{profile['missing_rate']:.2%}"
    )

    print(
        f"  Untracked rate       : "
        f"{profile['untracked_rate']:.2%}"
    )

    print(
        f"  High/Critical rate   : "
        f"{profile['high_risk_rate']:.2%}"
    )

    print(
        f"  Protected file rate  : "
        f"{profile['protected_file_rate']:.2%}"
    )

    print(
        f"  Unique paths         : "
        f"{profile['unique_paths']}"
    )

    print(
        f"  Unique components    : "
        f"{profile['unique_components']}"
    )

    print(
        f"  Rare paths           : "
        f"{len(profile['rare_paths'])}"
    )

    print(
        f"  Rare components      : "
        f"{len(profile['rare_components'])}"
    )

    # System context availability
    context = profile.get("system_context", {})

    print(
        f"  System context       : "
        f"{'AVAILABLE' if context.get('available') else 'UNAVAILABLE'}"
    )

    print(
        f"  Profile file         : "
        f"{PROFILE_FILE}"
    )

    print()
    print(
        "  IMPORTANT:"
    )
    print(
        "  This profile represents the explicitly selected"
    )
    print(
        "  observation window. It is NOT an automatic"
    )
    print(
        "  classification of all historical events."
    )

    print("=" * 68)


# ---------------------------------------------------------------------------
# CLI: show
# ---------------------------------------------------------------------------

def cmd_show(args) -> None:
    """Display the current behavioral profile."""

    try:
        profile = load_profile()

    except ValueError as exc:
        logger.error(
            "Cannot load profile: %s",
            exc,
        )
        sys.exit(1)

    if profile is None:
        print("[INFO] No behavioral profile found.")
        print(
            "       Create one with:"
        )
        print(
            "       sudo python3 profile_engine.py create"
        )
        return

    print()
    print("=" * 68)
    print("  BootGuard Behavioral Profile")
    print("=" * 68)

    print(
        f"  Schema version       : "
        f"{profile.get('schema_version')}"
    )

    print(
        f"  Profile version      : "
        f"{profile.get('profile_version')}"
    )

    print(
        f"  Created at           : "
        f"{profile.get('created_at')}"
    )

    print(
        f"  Updated at           : "
        f"{profile.get('updated_at')}"
    )

    print(
        f"  Source events        : "
        f"{profile.get('source_event_count')}"
    )

    source = profile.get("source", {})

    print(
        f"  Real events only     : "
        f"{source.get('real_events_only')}"
    )

    print(
        f"  Synthetic events     : "
        f"{source.get('synthetic_events_used')}"
    )

    period = profile.get(
        "analysis_period",
        {},
    )

    print(
        f"  Analysis start       : "
        f"{period.get('start')}"
    )

    print(
        f"  Analysis end         : "
        f"{period.get('end')}"
    )

    print(
        f"  Modification rate    : "
        f"{profile.get('modification_rate', 0):.2%}"
    )

    print(
        f"  Missing rate         : "
        f"{profile.get('missing_rate', 0):.2%}"
    )

    print(
        f"  Untracked rate       : "
        f"{profile.get('untracked_rate', 0):.2%}"
    )

    print(
        f"  High/Critical rate   : "
        f"{profile.get('high_risk_rate', 0):.2%}"
    )

    print(
        f"  Protected rate       : "
        f"{profile.get('protected_file_rate', 0):.2%}"
    )

    print(
        f"  Unique paths         : "
        f"{profile.get('unique_paths')}"
    )

    print(
        f"  Unique components    : "
        f"{profile.get('unique_components')}"
    )

    _print_distribution(
        "Event Type Distribution",
        profile.get(
            "event_type_distribution",
            {},
        ),
    )

    _print_distribution(
        "Status Distribution",
        profile.get(
            "status_distribution",
            {},
        ),
    )

    _print_distribution(
        "Risk Distribution",
        profile.get(
            "risk_distribution",
            {},
        ),
    )

    _print_distribution(
        "Component Distribution",
        profile.get(
            "component_distribution",
            {},
        ),
    )

    _print_distribution(
        "Operation Distribution",
        profile.get(
            "operation_distribution",
            {},
        ),
    )

    # --------------------------------------------------------------
    # System context summary
    # --------------------------------------------------------------

    print()
    print("  System Context:")

    context = profile.get(
        "system_context",
        {},
    )

    if not context.get("available"):
        print("    Status               : UNAVAILABLE")

        if context.get("collection_error"):
            print(
                f"    Reason               : "
                f"{context['collection_error']}"
            )

    else:
        print("    Status               : AVAILABLE")

        data = context.get(
            "data",
            {},
        )

        # The collector output is intentionally displayed defensively
        # because its exact nested structure may evolve in Phase 2.

        system = data.get(
            "system",
            {},
        )

        if isinstance(system, dict):
            if system.get("hostname"):
                print(
                    f"    Hostname             : "
                    f"{system.get('hostname')}"
                )

            if system.get("kernel_version"):
                print(
                    f"    Kernel               : "
                    f"{system.get('kernel_version')}"
                )

            if system.get("boot_id"):
                print(
                    f"    Boot ID              : "
                    f"{system.get('boot_id')}"
                )

        package_manager = data.get(
            "package_manager",
            {},
        )

        if isinstance(package_manager, dict):
            dpkg = package_manager.get(
                "dpkg",
                {},
            )

            apt = package_manager.get(
                "apt",
                {},
            )

            if isinstance(dpkg, dict):
                print(
                    f"    DPKG activity        : "
                    f"{dpkg.get('available')}"
                )

            if isinstance(apt, dict):
                print(
                    f"    APT activity         : "
                    f"{apt.get('available')}"
                )

    # --------------------------------------------------------------
    # Rare paths
    # --------------------------------------------------------------

    rare_paths = profile.get(
        "rare_paths",
        [],
    )

    if rare_paths:
        print()
        print(
            f"  Rare paths "
            f"(seen ≤ {RARE_THRESHOLD}x):"
        )

        for path in rare_paths[:10]:
            print(
                f"    {path}"
            )

        if len(rare_paths) > 10:
            print(
                f"    ... and "
                f"{len(rare_paths) - 10} more"
            )

    # --------------------------------------------------------------
    # Rare components
    # --------------------------------------------------------------

    rare_components = profile.get(
        "rare_components",
        [],
    )

    if rare_components:
        print()
        print(
            f"  Rare components "
            f"(seen ≤ {RARE_THRESHOLD}x):"
        )

        for component in rare_components:
            print(
                f"    {component}"
            )

    print()
    print(
        f"  Profile file         : "
        f"{PROFILE_FILE}"
    )

    print("=" * 68)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    """BootGuard profile engine CLI."""

    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
    )

    parser = argparse.ArgumentParser(
        description=(
            "BootGuard Phase 2 Behavioral Profile Engine"
        )
    )

    parser.add_argument(
        "--log",
        type=Path,
        default=EVENT_LOG,
        help=(
            f"Path to events.jsonl "
            f"(default: {EVENT_LOG})"
        ),
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    # --------------------------------------------------------------
    # create
    # --------------------------------------------------------------

    create_parser = subparsers.add_parser(
        "create",
        help=(
            "Create behavioral profile from "
            "an explicitly selected event window"
        ),
    )

    create_parser.add_argument(
        "--since",
        type=str,
        default=None,
        help=(
            "Include events at or after this "
            "ISO-8601 datetime"
        ),
    )

    create_parser.add_argument(
        "--until",
        type=str,
        default=None,
        help=(
            "Include events before this "
            "ISO-8601 datetime"
        ),
    )

    # --------------------------------------------------------------
    # show
    # --------------------------------------------------------------

    subparsers.add_parser(
        "show",
        help="Show current behavioral profile",
    )

    args = parser.parse_args()

    if args.command == "create":
        cmd_create(args)

    elif args.command == "show":
        cmd_show(args)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    main()
