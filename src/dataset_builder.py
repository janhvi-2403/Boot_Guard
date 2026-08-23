#!/usr/bin/env python3
"""
BootGuard Dataset Builder
==========================
Reads real BootGuard events from events.jsonl and produces:

  /var/lib/bootguard/security_events.csv   — per-event feature CSV
  /var/lib/bootguard/security_events.json  — per-event feature JSON

Data integrity policy:
  - Only real events from events.jsonl are included.
  - Synthetic data is NEVER written to production output files.
  - Synthetic data is allowed only inside unit tests (see tests/).
  - If events.jsonl is empty or missing, empty output files are created
    with correct headers (not an error condition).

Usage:
  python3 dataset_builder.py [--log PATH] [--out-dir PATH]
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from dataclasses import asdict
from pathlib import Path

from event_loader import EVENT_LOG, load_events
from feature_engine import extract_features_with_context

logger = logging.getLogger("bootguard.dataset_builder")

DEFAULT_OUT_DIR = Path("/var/lib/bootguard")

# CSV column order (matches EventFeatures field order)
CSV_COLUMNS = [
    "event_id", "timestamp_iso", "hour", "day_of_week", "day_of_week_name",
    "event_type", "inotify_ops",
    "has_create", "has_modify", "has_close_write", "has_delete",
    "has_move", "has_attrib",
    "path", "component", "is_protected_file",
    "integrity_status", "has_hash_change",
    "expected_sha256", "actual_sha256",
    "risk", "risk_score",
    "file_event_count", "file_modify_count", "burst_flag",
]


def build_dataset(
    log_path: Path = EVENT_LOG,
    out_dir: Path = DEFAULT_OUT_DIR,
    verbose: bool = True,
) -> dict:
    """
    Load events, extract features, write CSV + JSON dataset files.

    Returns a summary dict with counts.
    """
    events, malformed = load_events(log_path)

    if malformed:
        logger.warning("%d malformed event lines were skipped.", malformed)

    features = extract_features_with_context(events)

    out_dir.mkdir(parents=True, exist_ok=True)

    csv_path = out_dir / "security_events.csv"
    json_path = out_dir / "security_events.json"

    # --- Write CSV ---
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for ef in features:
            row = asdict(ef)
            writer.writerow(row)

    # --- Write JSON ---
    records = [asdict(ef) for ef in features]
    with json_path.open("w", encoding="utf-8") as fh:
        json.dump(records, fh, indent=2, default=str)

    summary = {
        "events_loaded": len(events),
        "malformed_lines": malformed,
        "features_extracted": len(features),
        "csv_path": str(csv_path),
        "json_path": str(json_path),
    }

    if verbose:
        print()
        print("=" * 60)
        print("  BootGuard Dataset Builder")
        print("=" * 60)
        print(f"  Events loaded       : {summary['events_loaded']}")
        print(f"  Malformed lines     : {summary['malformed_lines']}")
        print(f"  Features extracted  : {summary['features_extracted']}")
        print(f"  CSV output          : {csv_path}")
        print(f"  JSON output         : {json_path}")
        print("=" * 60)

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build BootGuard security event dataset from real events."
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=EVENT_LOG,
        help=f"Path to events.jsonl (default: {EVENT_LOG})",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help=f"Output directory (default: {DEFAULT_OUT_DIR})",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
    )

    build_dataset(log_path=args.log, out_dir=args.out_dir)


if __name__ == "__main__":
    main()
