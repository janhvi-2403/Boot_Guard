#!/usr/bin/env python3
"""
BootGuard Behavioral Profile Engine
=====================================
Creates and manages the behavioral profile that describes "normal"
boot-integrity behavior.

Design principles:
  - The profile is EXPLICITLY created from a selected observation window.
    It is NOT automatically built from all historical events.
  - The administrator chooses which events are "normal" — BootGuard does
    not auto-classify historical events as normal.
  - Profile stored at /var/lib/bootguard/behavior_profile.json.
  - The profile is immutable once created (versioned updates only).
  - Requires sudo (writes to /var/lib/bootguard/).

Profile schema (v1):
  schema_version       — int
  profile_version      — int (monotonically increasing)
  created_at           — ISO 8601 UTC
  updated_at           — ISO 8601 UTC
  source_event_count   — number of events used to build this profile
  analysis_period      — {start, end} ISO 8601
  event_type_dist      — {type: count}
  status_distribution  — {status: count}
  risk_distribution    — {risk: count}
  component_dist       — {component: count}
  hour_distribution    — {hour: count}
  day_distribution     — {dow: count}
  path_event_counts    — {path: count}
  path_modify_counts   — {path: count}
  protected_file_rate  — fraction of events on protected files
  modification_rate    — fraction of events that are MODIFIED
  unique_paths         — int
  rare_components      — [component] seen ≤ RARE_THRESHOLD times in profile
  rare_paths           — [path] seen ≤ RARE_THRESHOLD times in profile
  burst_window_seconds — int (used for burst detection)
  burst_threshold      — int

Usage:
  sudo python3 profile_engine.py create [--since ISO] [--until ISO]
  python3 profile_engine.py show
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from event_loader import EVENT_LOG, load_events
from feature_engine import (
    BURST_THRESHOLD,
    BURST_WINDOW_SECONDS,
    compute_aggregate,
    is_protected,
)

logger = logging.getLogger("bootguard.profile_engine")

PROFILE_FILE = Path("/var/lib/bootguard/behavior_profile.json")
PROFILE_SCHEMA_VERSION = 1
RARE_THRESHOLD = 2   # A component/path seen ≤ this many times is "rare"


# ---------------------------------------------------------------------------
# Profile building
# ---------------------------------------------------------------------------

def build_profile(
    events_path: Path = EVENT_LOG,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
) -> dict:
    """
    Build a behavioral profile from events within a time window.

    Args:
        events_path: Path to events.jsonl.
        since:       Start of observation window (inclusive). If None, uses earliest.
        until:       End of observation window (exclusive). If None, uses latest.

    Returns:
        Profile dict ready for JSON serialisation.

    Raises:
        ValueError: No events found in the specified window.
    """
    events, malformed = load_events(events_path, since=since, until=until)

    if not events:
        raise ValueError(
            "No events found in the specified window. "
            "Cannot build a behavioral profile from zero events.\n"
            "Run the monitor for a period of normal operation first, "
            "then create a profile."
        )

    if malformed:
        logger.warning(
            "%d malformed event lines were skipped during profile creation.",
            malformed,
        )

    agg = compute_aggregate(events)

    # Compute rates
    total = agg.total_events
    protected_rate = (
        round(agg.protected_file_events / total, 4) if total > 0 else 0.0
    )
    modification_rate = (
        round(agg.count_modified / total, 4) if total > 0 else 0.0
    )

    # Identify rare components (seen very infrequently in the profile period)
    rare_components = [
        comp for comp, count in agg.component_counts.items()
        if count <= RARE_THRESHOLD
    ]

    # Identify rare paths
    rare_paths = [
        path for path, count in agg.path_event_counts.items()
        if count <= RARE_THRESHOLD
    ]

    now = datetime.now(timezone.utc).isoformat()

    profile: dict = {
        "schema_version": PROFILE_SCHEMA_VERSION,
        "profile_version": 1,
        "created_at": now,
        "updated_at": now,
        "source_event_count": total,
        "malformed_events_skipped": malformed,
        "analysis_period": {
            "start": agg.earliest_event,
            "end": agg.latest_event,
        },
        "status_distribution": {
            "UNCHANGED": agg.count_unchanged,
            "MODIFIED":  agg.count_modified,
            "MISSING":   agg.count_missing,
            "UNTRACKED": agg.count_untracked,
            "HASH_ERROR": agg.count_hash_error,
        },
        "risk_distribution": {
            "CRITICAL": agg.count_critical,
            "HIGH":     agg.count_high,
            "MEDIUM":   agg.count_medium,
            "LOW":      agg.count_low,
        },
        "component_distribution": agg.component_counts,
        "hour_distribution": {str(k): v for k, v in agg.hour_distribution.items()},
        "day_distribution": {str(k): v for k, v in agg.day_distribution.items()},
        "path_event_counts": agg.path_event_counts,
        "path_modify_counts": agg.path_modify_counts,
        "protected_file_rate": protected_rate,
        "modification_rate": modification_rate,
        "unique_paths": agg.unique_paths,
        "rare_components": rare_components,
        "rare_paths": rare_paths,
        "burst_window_seconds": BURST_WINDOW_SECONDS,
        "burst_threshold": BURST_THRESHOLD,
        "note": (
            "This profile represents explicitly selected normal behavior. "
            "It was not automatically inferred. "
            "Anomaly detection compares new events against this profile."
        ),
    }

    return profile


def load_profile(profile_path: Path = PROFILE_FILE) -> Optional[dict]:
    """
    Load the behavioral profile.

    Returns None if no profile exists (rather than raising).
    Raises ValueError on malformed profile.
    """
    if not profile_path.exists():
        return None

    with profile_path.open("r", encoding="utf-8") as fh:
        try:
            profile = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Behavioral profile is not valid JSON: {profile_path}\n"
                f"Detail: {exc}"
            ) from exc

    if not isinstance(profile, dict):
        raise ValueError("Behavioral profile root must be a JSON object.")

    return profile


def save_profile(profile: dict, profile_path: Path = PROFILE_FILE) -> None:
    """Write the behavioral profile atomically."""
    import os
    import tempfile

    profile_path.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp = tempfile.mkstemp(
        dir=profile_path.parent,
        prefix=".bootguard_profile_",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(profile, fh, indent=2)
        os.replace(tmp, profile_path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# CLI actions
# ---------------------------------------------------------------------------

def cmd_create(args) -> None:
    """Create a new behavioral profile."""
    since: Optional[datetime] = None
    until: Optional[datetime] = None

    if args.since:
        try:
            since = datetime.fromisoformat(args.since)
        except ValueError:
            logger.error("Invalid --since datetime: %s", args.since)
            sys.exit(1)

    if args.until:
        try:
            until = datetime.fromisoformat(args.until)
        except ValueError:
            logger.error("Invalid --until datetime: %s", args.until)
            sys.exit(1)

    try:
        profile = build_profile(events_path=args.log, since=since, until=until)
    except ValueError as exc:
        logger.error("%s", exc)
        sys.exit(1)

    # If a profile already exists, bump the version
    existing = load_profile()
    if existing:
        old_ver = existing.get("profile_version", 1)
        profile["profile_version"] = old_ver + 1
        logger.info(
            "Existing profile (version %d) will be replaced by version %d.",
            old_ver, profile["profile_version"],
        )

    save_profile(profile)

    print()
    print("=" * 60)
    print("  BootGuard Behavioral Profile Created")
    print("=" * 60)
    print(f"  Profile version    : {profile['profile_version']}")
    print(f"  Source events      : {profile['source_event_count']}")
    print(f"  Analysis window    : {profile['analysis_period']['start']}")
    print(f"                       → {profile['analysis_period']['end']}")
    print(f"  Modification rate  : {profile['modification_rate']:.2%}")
    print(f"  Protected rate     : {profile['protected_file_rate']:.2%}")
    print(f"  Unique paths       : {profile['unique_paths']}")
    print(f"  Profile file       : {PROFILE_FILE}")
    print()
    print("  IMPORTANT: This profile represents normal behavior YOU selected.")
    print("  Only events in the specified window were used.")
    print("=" * 60)


def cmd_show(args) -> None:
    """Display the current behavioral profile."""
    try:
        profile = load_profile()
    except ValueError as exc:
        logger.error("Cannot load profile: %s", exc)
        sys.exit(1)

    if profile is None:
        print("[INFO] No behavioral profile found.")
        print(f"       Create one with: sudo python3 profile_engine.py create")
        return

    print()
    print("=" * 60)
    print("  BootGuard Behavioral Profile")
    print("=" * 60)
    print(f"  Schema version    : {profile.get('schema_version')}")
    print(f"  Profile version   : {profile.get('profile_version')}")
    print(f"  Created at        : {profile.get('created_at')}")
    print(f"  Updated at        : {profile.get('updated_at')}")
    print(f"  Source events     : {profile.get('source_event_count')}")

    period = profile.get("analysis_period", {})
    print(f"  Analysis start    : {period.get('start')}")
    print(f"  Analysis end      : {period.get('end')}")

    print(f"  Modification rate : {profile.get('modification_rate', 0):.2%}")
    print(f"  Protected rate    : {profile.get('protected_file_rate', 0):.2%}")
    print(f"  Unique paths      : {profile.get('unique_paths')}")

    print()
    print("  Status Distribution:")
    for k, v in profile.get("status_distribution", {}).items():
        print(f"    {k:15} : {v}")

    print()
    print("  Risk Distribution:")
    for k, v in profile.get("risk_distribution", {}).items():
        print(f"    {k:15} : {v}")

    print()
    print("  Component Distribution:")
    for k, v in sorted(profile.get("component_distribution", {}).items()):
        print(f"    {k:20} : {v}")

    rare = profile.get("rare_paths", [])
    if rare:
        print()
        print(f"  Rare paths (seen ≤ {RARE_THRESHOLD}x in profile):")
        for p in rare[:10]:
            print(f"    {p}")
        if len(rare) > 10:
            print(f"    ... and {len(rare) - 10} more")

    print("=" * 60)


def main() -> None:
    import argparse

    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
    )

    parser = argparse.ArgumentParser(
        description="BootGuard Behavioral Profile Engine"
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=EVENT_LOG,
        help=f"Path to events.jsonl (default: {EVENT_LOG})",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # create
    create_parser = subparsers.add_parser(
        "create",
        help="Create behavioral profile from events",
    )
    create_parser.add_argument(
        "--since",
        type=str,
        default=None,
        help="Include events at or after this ISO 8601 datetime",
    )
    create_parser.add_argument(
        "--until",
        type=str,
        default=None,
        help="Include events before this ISO 8601 datetime",
    )

    # show
    subparsers.add_parser("show", help="Show current behavioral profile")

    args = parser.parse_args()

    if args.command == "create":
        cmd_create(args)
    elif args.command == "show":
        cmd_show(args)


if __name__ == "__main__":
    main()
