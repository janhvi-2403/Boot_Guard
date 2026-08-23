#!/usr/bin/env python3
"""
BootGuard Security Intelligence CLI
=====================================
Phase 1 + Phase 2 command-line interface.

Commands:
  summary          — Phase 1: quick event log summary (no sudo)
  build-dataset    — Phase 2: extract features → security_events.csv / .json
  profile create   — Phase 2: create behavioral profile from events (sudo)
  profile show     — Phase 2: show current behavioral profile
  analyze          — Phase 2: run anomaly detection (with or without profile)
  report           — Phase 2: full report → security_report.json / .txt (sudo)

Usage examples:
  python3 security_analyzer_new.py summary
  python3 security_analyzer_new.py build-dataset
  sudo python3 security_analyzer_new.py profile create
  sudo python3 security_analyzer_new.py profile create --since 2026-08-24T00:00:00+00:00
  python3 security_analyzer_new.py profile show
  sudo python3 security_analyzer_new.py analyze
  sudo python3 security_analyzer_new.py report

All Phase 2 analysis is based exclusively on real events from events.jsonl.
No synthetic data is used in any production output.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter
from pathlib import Path

from event_loader import EVENT_LOG, load_events

logger = logging.getLogger("bootguard.cli")


# ---------------------------------------------------------------------------
# summary  (Phase 1 backward-compatible)
# ---------------------------------------------------------------------------

def cmd_summary(args) -> None:
    """Quick summary of the event log — equivalent to old security_analyzer_new.py."""
    events, malformed = load_events(args.log)

    if malformed:
        print(f"[WARNING] {malformed} malformed line(s) skipped in event log.")

    if not events:
        print("[INFO] No valid BootGuard events found.")
        print(f"       Event log: {args.log}")
        return

    status_counter: Counter = Counter()
    risk_counter: Counter = Counter()
    event_name_counter: Counter = Counter()
    path_counter: Counter = Counter()

    for ev in events:
        if ev.integrity_status:
            status_counter[ev.integrity_status] += 1
        if ev.risk:
            risk_counter[ev.risk] += 1
        for op in ev.events:
            event_name_counter[op] += 1
        if ev.path:
            path_counter[ev.path] += 1

    print()
    print("=" * 60)
    print("        BOOTGUARD SECURITY ANALYSIS")
    print("=" * 60)
    print()
    print(f"Total events: {len(events)}")

    print()
    print("Integrity Status")
    print("-" * 30)
    for status, count in sorted(status_counter.items()):
        print(f"{status:20} : {count}")

    print()
    print("Risk Levels")
    print("-" * 30)
    for risk, count in sorted(risk_counter.items()):
        print(f"{risk:20} : {count}")

    print()
    print("Filesystem Events")
    print("-" * 30)
    for name, count in sorted(event_name_counter.items()):
        print(f"{name:20} : {count}")

    print()
    print("Top Affected Paths")
    print("-" * 30)
    for path, count in path_counter.most_common(20):
        print(f"{count:3}  {path}")

    print()
    print("=" * 60)


# ---------------------------------------------------------------------------
# build-dataset  (Phase 2)
# ---------------------------------------------------------------------------

def cmd_build_dataset(args) -> None:
    from dataset_builder import build_dataset
    build_dataset(log_path=args.log)


# ---------------------------------------------------------------------------
# profile  (Phase 2)
# ---------------------------------------------------------------------------

def cmd_profile(args) -> None:
    from profile_engine import cmd_create, cmd_show
    if args.profile_command == "create":
        cmd_create(args)
    elif args.profile_command == "show":
        cmd_show(args)
    else:
        print("[ERROR] Unknown profile subcommand.", file=sys.stderr)
        sys.exit(1)


# ---------------------------------------------------------------------------
# analyze  (Phase 2)
# ---------------------------------------------------------------------------

def cmd_analyze(args) -> None:
    """
    Run Phase 2 anomaly detection.

    Loads events, optionally loads behavioral profile, runs anomaly detector,
    and prints per-finding summaries.
    """
    from anomaly_detector import analyze_events
    from profile_engine import load_profile

    events, malformed = load_events(args.log)

    if not events:
        print("[INFO] No events to analyze.")
        return

    if malformed:
        print(f"[WARNING] {malformed} malformed event lines skipped.")

    # Load profile (optional — analysis runs without it, with reduced rules)
    try:
        profile = load_profile()
    except Exception as exc:
        print(f"[WARNING] Could not load profile: {exc}")
        profile = None

    if profile:
        print(f"[OK] Behavioral profile loaded (version {profile.get('profile_version')}).")
    else:
        print(
            "[INFO] No behavioral profile found. "
            "Profile-dependent rules will not be applied.\n"
            "       Create a profile: sudo python3 security_analyzer_new.py profile create"
        )

    anomaly_results, sequence_findings = analyze_events(events, profile)

    normal = sum(1 for r in anomaly_results if r.classification == "NORMAL")
    suspicious = sum(1 for r in anomaly_results if r.classification == "SUSPICIOUS")
    anomalous = sum(1 for r in anomaly_results if r.classification == "ANOMALOUS")

    print()
    print("=" * 60)
    print("  BOOTGUARD ANOMALY DETECTION RESULTS")
    print("=" * 60)
    print(f"  Events analyzed  : {len(events)}")
    print(f"  Normal           : {normal}")
    print(f"  Suspicious       : {suspicious}")
    print(f"  Anomalous        : {anomalous}")

    if sequence_findings:
        print()
        print(f"  Suspicious Sequences Detected: {len(sequence_findings)}")
        for sf in sequence_findings:
            print(f"    [{sf.get('type')}] {sf.get('description', '')}")

    non_normal = [r for r in anomaly_results if r.classification != "NORMAL"]
    if non_normal:
        print()
        print("  Non-Normal Findings:")
        print("-" * 60)
        for result in sorted(non_normal, key=lambda r: r.score, reverse=True):
            print(f"  [{result.classification:10}] score={result.score:3}  {result.path}")
            for reason in result.reasons[:2]:  # top 2 reasons
                print(f"                   • {reason}")
    else:
        print()
        print("  No suspicious or anomalous findings detected.")

    print()
    print("  Run 'sudo python3 security_analyzer_new.py report' for full details.")
    print("=" * 60)


# ---------------------------------------------------------------------------
# report  (Phase 2)
# ---------------------------------------------------------------------------

def cmd_report(args) -> None:
    """Generate full security report (JSON + text)."""
    from anomaly_detector import analyze_events
    from explainability import explain_all
    from profile_engine import load_profile
    from report_generator import REPORT_JSON, REPORT_TXT, generate_reports

    events, malformed = load_events(args.log)

    if not events:
        print("[INFO] No events to report on.")
        return

    if malformed:
        print(f"[WARNING] {malformed} malformed event lines skipped.")

    try:
        profile = load_profile()
    except Exception as exc:
        print(f"[WARNING] Could not load profile: {exc}")
        profile = None

    anomaly_results, sequence_findings = analyze_events(events, profile)

    events_by_id = {ev.event_id: ev for ev in events if ev.event_id}
    findings = explain_all(anomaly_results, events_by_id, profile)

    json_path, txt_path = generate_reports(
        events, anomaly_results, findings, sequence_findings, profile
    )

    normal = sum(1 for r in anomaly_results if r.classification == "NORMAL")
    suspicious = sum(1 for r in anomaly_results if r.classification == "SUSPICIOUS")
    anomalous = sum(1 for r in anomaly_results if r.classification == "ANOMALOUS")

    print()
    print("=" * 60)
    print("  BOOTGUARD SECURITY REPORT GENERATED")
    print("=" * 60)
    print(f"  Events analyzed  : {len(events)}")
    print(f"  Normal           : {normal}")
    print(f"  Suspicious       : {suspicious}")
    print(f"  Anomalous        : {anomalous}")
    print(f"  Findings         : {len(findings)}")
    print(f"  Sequences        : {len(sequence_findings)}")
    print()
    print(f"  JSON report : {json_path}")
    print(f"  Text report : {txt_path}")
    print()

    # Print text report to stdout as well
    try:
        print(txt_path.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"[WARNING] Could not read text report: {exc}")

    print("=" * 60)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
    )

    parser = argparse.ArgumentParser(
        description=(
            "BootGuard Security Intelligence CLI\n"
            "Phase 1: deterministic boot integrity monitoring\n"
            "Phase 2: behavioral anomaly detection"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "--log",
        type=Path,
        default=EVENT_LOG,
        help=f"Path to events.jsonl (default: {EVENT_LOG})",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # --- summary ---
    subparsers.add_parser(
        "summary",
        help="Phase 1: quick event log summary",
    )

    # --- build-dataset ---
    subparsers.add_parser(
        "build-dataset",
        help="Phase 2: extract features → security_events.csv / .json",
    )

    # --- profile ---
    profile_parser = subparsers.add_parser(
        "profile",
        help="Phase 2: manage behavioral profile",
    )
    profile_sub = profile_parser.add_subparsers(
        dest="profile_command",
        required=True,
    )

    profile_create = profile_sub.add_parser("create", help="Create behavioral profile")
    profile_create.add_argument(
        "--since",
        type=str,
        default=None,
        help="Include events at or after this ISO 8601 datetime",
    )
    profile_create.add_argument(
        "--until",
        type=str,
        default=None,
        help="Include events before this ISO 8601 datetime",
    )

    profile_sub.add_parser("show", help="Show current behavioral profile")

    # --- analyze ---
    subparsers.add_parser(
        "analyze",
        help="Phase 2: run anomaly detection",
    )

    # --- report ---
    subparsers.add_parser(
        "report",
        help="Phase 2: generate full security report",
    )

    args = parser.parse_args()

    dispatch = {
        "summary":       cmd_summary,
        "build-dataset": cmd_build_dataset,
        "profile":       cmd_profile,
        "analyze":       cmd_analyze,
        "report":        cmd_report,
    }

    handler = dispatch.get(args.command)
    if handler:
        handler(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()