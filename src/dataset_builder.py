
#!/usr/bin/env python3
"""
BootGuard Dataset Builder
==========================

Phase 2 dataset construction.

Reads real BootGuard events from events.jsonl and produces:

    /var/lib/bootguard/security_events.csv
    /var/lib/bootguard/security_events.json

Phase 2 additions:
    - Collects real system context from system_context.py
    - Passes system context into feature_engine.py
    - Writes all new Phase 2 features
    - Preserves real-event-only policy
    - Records dataset metadata
    - Handles unavailable system context gracefully

Data integrity policy:
    - Only real events from events.jsonl are included.
    - Synthetic data is NEVER written to production output.
    - Missing/empty event log is valid and produces empty datasets.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from event_loader import EVENT_LOG, load_events
from feature_engine import (
    AggregateFeatures,
    aggregate_features_to_dict,
    extract_features_with_context,
)
from system_context import collect_contexts
from storage import EVENTS_DIR


logger = logging.getLogger("bootguard.dataset_builder")


# ============================================================================
# Configuration
# ============================================================================

DEFAULT_OUT_DIR = EVENTS_DIR


# ============================================================================
# CSV columns
# ============================================================================

# Keep this explicit instead of deriving it dynamically.
# This makes the production dataset schema predictable.

CSV_COLUMNS = [
    # Identity
    "event_id",
    "timestamp_iso",

    # Temporal
    "hour",
    "day_of_week",
    "day_of_week_name",
    "seconds_since_previous_event",

    # Event
    "event_type",
    "inotify_ops",

    "has_create",
    "has_modify",
    "has_close_write",
    "has_delete",
    "has_move",
    "has_attrib",

    # Path
    "path",
    "component",
    "is_protected_file",

    # Integrity
    "integrity_status",
    "has_hash_change",
    "expected_sha256",
    "actual_sha256",

    # Risk
    "risk",
    "risk_score",

    # Frequency
    "file_event_count",
    "file_modify_count",
    "burst_flag",
    "burst_event_count",

    # Phase 2 correlation/context
    "correlated_path_activity",

    "package_activity_context",
    "dpkg_activity",
    "apt_activity",
    "kernel_package_activity",

    "journal_package_activity",
    "journal_boot_activity",
    "journal_kernel_activity",

    "current_boot_session",

    # Derived security indicators
    "suspicious_activity_score",

    "protected_modification",
    "untracked_protected_file",
    "modification_without_expected_hash",
]


# ============================================================================
# Helpers
# ============================================================================

def _safe_collect_system_context(events: list[Any]) -> Any:
    """
    Collect system context without allowing a context-collector failure
    to destroy dataset generation.

    Phase 2 should degrade gracefully.

    If system_context.py encounters an unavailable command, permission
    issue, or optional subsystem, feature extraction can still continue
    with context=None.
    """

    try:
        context = collect_contexts(events)

        logger.info(
            "System context collected successfully."
        )

        return context

    except Exception as exc:
        logger.warning(
            "System context collection failed: %s",
            exc,
        )

        logger.warning(
            "Continuing dataset generation without system context."
        )

        return None


def _context_to_dict(context: Any) -> dict:
    """
    Convert system-context object into a JSON-safe dictionary.

    Supports:
        - dataclasses
        - dictionaries
        - regular objects
    """

    if context is None:
        return {}

    if isinstance(context, dict):
        return context

    try:
        return asdict(context)
    except TypeError:
        pass

    try:
        return {
            key: value
            for key, value in vars(context).items()
            if not key.startswith("_")
        }
    except TypeError:
        return {}


def _write_csv(
    csv_path: Path,
    features: list[Any],
) -> None:
    """Write EventFeatures records to CSV."""

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as fh:

        writer = csv.DictWriter(
            fh,
            fieldnames=CSV_COLUMNS,
            extrasaction="ignore",
        )

        writer.writeheader()

        for feature in features:
            row = asdict(feature)

            # Ensure only the declared production schema is written.
            writer.writerow(row)


def _write_json(
    json_path: Path,
    features: list[Any],
) -> None:
    """Write EventFeatures records to JSON."""

    records = [
        asdict(feature)
        for feature in features
    ]

    with json_path.open(
        "w",
        encoding="utf-8",
    ) as fh:

        json.dump(
            records,
            fh,
            indent=2,
            default=str,
        )


def _write_metadata(
    metadata_path: Path,
    *,
    summary: dict,
    system_context: Any,
    aggregate: AggregateFeatures,
) -> None:
    """
    Write dataset metadata.

    This is intentionally separate from security_events.json.

    security_events.json contains per-event records.

    dataset_metadata.json contains information about how the dataset
    was generated and the aggregate characteristics of the observed
    real system events.
    """

    metadata = {
        "phase": "Phase 2",
        "dataset_type": "real_bootguard_events",
        "synthetic_data": False,

        "summary": summary,

        "aggregate_features": (
            aggregate_features_to_dict(aggregate)
        ),

        "system_context": (
            _context_to_dict(system_context)
        ),
    }

    with metadata_path.open(
        "w",
        encoding="utf-8",
    ) as fh:

        json.dump(
            metadata,
            fh,
            indent=2,
            default=str,
        )


# ============================================================================
# Dataset construction
# ============================================================================

def build_dataset(
    log_path: Path = EVENT_LOG,
    out_dir: Path = DEFAULT_OUT_DIR,
    verbose: bool = True,
) -> dict:
    """
    Build the Phase 2 dataset.

    Pipeline:

        events.jsonl
             |
             v
        event_loader
             |
             v
        SecurityEvent[]
             |
             +----------+
             |          |
             v          v
       system_context  events
             |          |
             +-----+----+
                   |
                   v
          feature_engine
                   |
                   v
          EventFeatures[]
                   |
          +--------+--------+
          |        |        |
          v        v        v
         CSV      JSON   metadata

    Returns:
        Summary dictionary.
    """

    # ------------------------------------------------------------------
    # 1. Load real events
    # ------------------------------------------------------------------

    logger.info(
        "Loading BootGuard events from %s",
        log_path,
    )

    events, malformed = load_events(
        log_path
    )

    if malformed:
        logger.warning(
            "%d malformed event lines were skipped.",
            malformed,
        )

    # ------------------------------------------------------------------
    # 2. Collect real system context
    # ------------------------------------------------------------------

    system_context = _safe_collect_system_context(events)

    # ------------------------------------------------------------------
    # 3. Extract Phase 2 features
    # ------------------------------------------------------------------

    features = extract_features_with_context(
        events,
        system_context=system_context,
    )

    # ------------------------------------------------------------------
    # 4. Aggregate statistics
    # ------------------------------------------------------------------

    aggregate = AggregateFeatures()

    if events:
        # Importantly, compute_aggregate remains compatible with
        # SecurityEvent objects.
        from feature_engine import compute_aggregate

        aggregate = compute_aggregate(
            events
        )

    # ------------------------------------------------------------------
    # 5. Create output directory
    # ------------------------------------------------------------------

    out_dir.mkdir(
        parents=True,
        exist_ok=True,
    )
    try:
        out_dir.chmod(0o755)
    except OSError:
        pass

    csv_path = (
        out_dir
        / "security_events.csv"
    )

    json_path = (
        out_dir
        / "security_events.json"
    )

    metadata_path = (
        out_dir
        / "dataset_metadata.json"
    )

    # ------------------------------------------------------------------
    # 6. Write per-event CSV
    # ------------------------------------------------------------------

    _write_csv(
        csv_path,
        features,
    )

    # ------------------------------------------------------------------
    # 7. Write per-event JSON
    # ------------------------------------------------------------------

    _write_json(
        json_path,
        features,
    )

    # ------------------------------------------------------------------
    # 8. Build summary
    # ------------------------------------------------------------------

    summary = {
        "events_loaded": len(events),
        "malformed_lines": malformed,
        "features_extracted": len(features),

        "system_context_available": (
            system_context is not None
        ),

        "synthetic_data": False,

        "csv_path": str(csv_path),
        "json_path": str(json_path),
        "metadata_path": str(metadata_path),
    }

    # ------------------------------------------------------------------
    # 9. Write metadata
    # ------------------------------------------------------------------

    _write_metadata(
        metadata_path,
        summary=summary,
        system_context=system_context,
        aggregate=aggregate,
    )

    for artifact in (csv_path, json_path, metadata_path):
        try:
            artifact.chmod(0o644)
        except OSError:
            pass

    # ------------------------------------------------------------------
    # 10. Console output
    # ------------------------------------------------------------------

    if verbose:

        print()
        print("=" * 65)
        print("  BootGuard Dataset Builder")
        print("  Phase 2")
        print("=" * 65)

        print(
            f"  Event log           : {log_path}"
        )

        print(
            f"  Events loaded       : "
            f"{summary['events_loaded']}"
        )

        print(
            f"  Malformed lines     : "
            f"{summary['malformed_lines']}"
        )

        print(
            f"  Features extracted  : "
            f"{summary['features_extracted']}"
        )

        print(
            f"  System context      : "
            f"{'AVAILABLE' if system_context is not None else 'UNAVAILABLE'}"
        )

        print(
            f"  Synthetic data      : "
            f"{'YES' if summary['synthetic_data'] else 'NO'}"
        )

        print()
        print(
            f"  Modified events     : "
            f"{aggregate.count_modified}"
        )

        print(
            f"  Missing events      : "
            f"{aggregate.count_missing}"
        )

        print(
            f"  Untracked events    : "
            f"{aggregate.count_untracked}"
        )

        print(
            f"  Protected events    : "
            f"{aggregate.protected_file_events}"
        )

        print(
            f"  Protected modified : "
            f"{aggregate.protected_file_modifications}"
        )

        print()
        print(
            f"  CSV output          : "
            f"{csv_path}"
        )

        print(
            f"  JSON output         : "
            f"{json_path}"
        )

        print(
            f"  Metadata output     : "
            f"{metadata_path}"
        )

        print("=" * 65)
        print()


    return summary


# ============================================================================
# CLI
# ============================================================================

def main() -> None:

    parser = argparse.ArgumentParser(
        description=(
            "Build BootGuard Phase 2 dataset "
            "from real security events."
        )
    )

    parser.add_argument(
        "--log",
        type=Path,
        default=EVENT_LOG,
        help=(
            "Path to events.jsonl "
            f"(default: {EVENT_LOG})"
        ),
    )

    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help=(
            "Output directory "
            f"(default: {DEFAULT_OUT_DIR})"
        ),
    )

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
    )

    try:

        build_dataset(
            log_path=args.log,
            out_dir=args.out_dir,
        )

    except KeyboardInterrupt:

        print()
        print(
            "Dataset generation interrupted."
        )

        sys.exit(130)

    except Exception as exc:

        logger.exception(
            "Dataset generation failed: %s",
            exc,
        )

        sys.exit(1)


# ============================================================================
# Entry point
# ============================================================================

if __name__ == "__main__":
    main()
