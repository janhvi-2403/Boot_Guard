#!/usr/bin/env python3
"""
BootGuard Security Intelligence CLI
===================================

Phase 1 + Phase 2 command-line interface.

Pipeline:

    events.jsonl
        |
        v
    event_loader
        |
        +--------------------------+
        |                          |
        v                          v
    system_context          feature_engine
        |                          |
        |                          v
        |                   anomaly_detector
        |                          |
        +--------------------------+
                   |
                   v
            explainability
                   |
                   v
            report_generator


Commands:

    summary
        Phase 1: quick event-log summary.

    build-dataset
        Phase 2: extract behavioral/context features and build dataset.

    profile create
        Create behavioral profile from real BootGuard events.

    profile show
        Display current behavioral profile.

    analyze
        Run deterministic anomaly detection.

    report
        Generate complete JSON + TXT security report.


Examples:

    sudo python3 security_analyzer_new.py summary

    sudo python3 security_analyzer_new.py build-dataset

    sudo python3 security_analyzer_new.py profile create

    sudo python3 security_analyzer_new.py profile create \
        --since 2026-08-24T00:00:00+00:00

    sudo python3 security_analyzer_new.py profile show

    sudo python3 security_analyzer_new.py analyze

    sudo python3 security_analyzer_new.py report


Design principles:

    - Real BootGuard events only.
    - No synthetic production events.
    - Deterministic analysis.
    - Explainable decisions.
    - System context is collected using the REAL event path
      and REAL event timestamp.
    - Failure of context collection does not break Phase 1.
    - Integrity verification remains the source of truth.
    - Correlation provides contextual evidence only.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


from event_loader import EVENT_LOG, load_events


logger = logging.getLogger("bootguard.cli")


# ============================================================================
# SYSTEM CONTEXT
# ============================================================================

def _get_event_timestamp(event: Any) -> Optional[datetime]:
    """
    Safely obtain the timestamp from a BootGuard event.

    The event_loader normally provides a datetime object.

    This helper also supports ISO strings so the CLI remains
    compatible with future event implementations.
    """

    timestamp = getattr(
        event,
        "timestamp",
        None,
    )

    if timestamp is None:
        return None

    if isinstance(timestamp, datetime):

        if timestamp.tzinfo is None:
            return timestamp.replace(
                tzinfo=timezone.utc
            )

        return timestamp

    if isinstance(timestamp, str):

        try:

            value = datetime.fromisoformat(
                timestamp
            )

            if value.tzinfo is None:
                value = value.replace(
                    tzinfo=timezone.utc
                )

            return value

        except ValueError:

            logger.warning(
                "Could not parse event timestamp: %s",
                timestamp,
            )

    return None


def _get_event_path(event: Any) -> Optional[str]:
    """
    Safely obtain the affected filesystem path.

    SecurityEvent implementations may expose the path as
    `path` or, in older versions, `event_path`.
    """

    path = getattr(
        event,
        "path",
        None,
    )

    if path:
        return str(path)

    path = getattr(
        event,
        "event_path",
        None,
    )

    if path:
        return str(path)

    return None


def _load_system_context(
    events: list,
) -> Optional[dict[str, Any]]:
    """
    Collect REAL system context for a real BootGuard event.

    IMPORTANT:

    The context collector must receive:

        event_path
        event_timestamp

    from the actual BootGuard event.

    We do NOT use a fake /boot/config path.

    We also do NOT silently replace the event timestamp with
    the current time.

    The resulting context can later be passed to
    event_correlation.py.
    """

    # ------------------------------------------------------------------
    # No events
    # ------------------------------------------------------------------

    if not events:

        logger.info(
            "No BootGuard events available for context collection."
        )

        return None

    # ------------------------------------------------------------------
    # Import system_context
    # ------------------------------------------------------------------

    try:

        from system_context import collect_contexts

    except ImportError as exc:

        logger.warning(
            "system_context.py could not be imported: %s",
            exc,
        )

        return None

    except Exception as exc:

        logger.warning(
            "system_context import failed: %s",
            exc,
        )

        return None

    # ------------------------------------------------------------------
    # Collect context using every actual event path and timestamp. A generic
    # current-time context would falsely associate historical activity.
    # ------------------------------------------------------------------

    try:

        logger.info(
            "Collecting live BOSS Linux system context..."
        )

        logger.info(
            "Collecting context for %d event(s).",
            len(events),
        )

        context = collect_contexts(events)

        if not isinstance(
            context,
            dict,
        ):

            logger.warning(
                "system_context.collect_context() "
                "returned an unexpected object."
            )

            return None

        logger.info(
            "System context collected successfully."
        )

        return context

    except TypeError as exc:

        logger.warning(
            "system_context API mismatch: %s",
            exc,
        )

    except Exception as exc:

        logger.warning(
            "System context collection failed: %s",
            exc,
        )

    return None


# ============================================================================
# CONTEXT SUMMARY
# ============================================================================

def _print_context_summary(
    context: Optional[Any],
) -> None:
    """
    Print a compact summary of system context.

    The full context may contain many journal and package entries,
    so only important indicators are displayed.
    """

    if context is None:

        print(
            "[INFO] System context unavailable."
        )

        print(
            "       Continuing with available event data."
        )

        return

    print(
        "[OK] System context collected successfully."
    )

    if not isinstance(
        context,
        dict,
    ):

        return

    # ------------------------------------------------------------------
    # General information
    # ------------------------------------------------------------------

    contexts = context.get("by_event_id", {})
    latest = next(reversed(contexts.values()), {}) if contexts else {}
    if not isinstance(latest, dict):
        latest = {}
    event_path = latest.get("event_path")
    event_timestamp = latest.get("event_timestamp")

    print(
        f"       Event path      : {event_path}"
    )

    print(
        f"       Event timestamp : {event_timestamp}"
    )

    # ------------------------------------------------------------------
    # DPKG
    # ------------------------------------------------------------------

    dpkg = latest.get(
        "dpkg",
        {},
    )

    if isinstance(
        dpkg,
        dict,
    ):

        print(
            "       DPKG available  : "
            f"{dpkg.get('available', False)}"
        )

        print(
            "       DPKG activity   : "
            f"{dpkg.get('activity_found', False)}"
        )

        print(
            "       DPKG events     : "
            f"{len(dpkg.get('events', []))}"
        )

    # ------------------------------------------------------------------
    # APT
    # ------------------------------------------------------------------

    apt = latest.get(
        "apt",
        {},
    )

    if isinstance(
        apt,
        dict,
    ):

        print(
            "       APT available   : "
            f"{apt.get('available', False)}"
        )

        print(
            "       APT activity    : "
            f"{apt.get('activity_found', False)}"
        )

        print(
            "       APT events      : "
            f"{len(apt.get('events', []))}"
        )

    # ------------------------------------------------------------------
    # Journal
    # ------------------------------------------------------------------

    journal = latest.get(
        "journal",
        {},
    )

    if isinstance(
        journal,
        dict,
    ):

        print(
            "       Journal         : "
            f"{journal.get('available', False)}"
        )

        print(
            "       Journal activity: "
            f"{journal.get('activity_found', False)}"
        )

        print(
            "       Journal events  : "
            f"{len(journal.get('events', []))}"
        )

    # ------------------------------------------------------------------
    # Package ownership
    # ------------------------------------------------------------------

    package_owner = latest.get(
        "package_owner",
        {},
    )

    if isinstance(
        package_owner,
        dict,
    ):

        print(
            "       Package managed : "
            f"{package_owner.get('owned', False)}"
        )

        print(
            "       Package         : "
            f"{package_owner.get('package')}"
        )


# ============================================================================
# SUMMARY
# ============================================================================

def cmd_summary(
    args,
) -> None:
    """
    Phase 1 backward-compatible event-log summary.

    No system context is required.
    """

    events, malformed = load_events(
        args.log
    )

    if malformed:

        print(
            f"[WARNING] {malformed} malformed "
            f"line(s) skipped in event log."
        )

    if not events:

        print(
            "[INFO] No valid BootGuard events found."
        )

        print(
            f"       Event log: {args.log}"
        )

        return

    status_counter: Counter = Counter()

    risk_counter: Counter = Counter()

    event_name_counter: Counter = Counter()

    path_counter: Counter = Counter()

    for ev in events:

        if ev.integrity_status:

            status_counter[
                ev.integrity_status
            ] += 1

        if ev.risk:

            risk_counter[
                ev.risk
            ] += 1

        for operation in ev.events:

            event_name_counter[
                operation
            ] += 1

        if ev.path:

            path_counter[
                ev.path
            ] += 1

    print()
    print("=" * 60)
    print(
        "        BOOTGUARD SECURITY ANALYSIS"
    )
    print("=" * 60)

    print()
    print(
        f"Total events: {len(events)}"
    )

    print()
    print("Integrity Status")
    print("-" * 30)

    for status, count in sorted(
        status_counter.items()
    ):

        print(
            f"{status:20} : {count}"
        )

    print()
    print("Risk Levels")
    print("-" * 30)

    for risk, count in sorted(
        risk_counter.items()
    ):

        print(
            f"{risk:20} : {count}"
        )

    print()
    print("Filesystem Events")
    print("-" * 30)

    for name, count in sorted(
        event_name_counter.items()
    ):

        print(
            f"{name:20} : {count}"
        )

    print()
    print("Top Affected Paths")
    print("-" * 30)

    for path, count in path_counter.most_common(
        20
    ):

        print(
            f"{count:3}  {path}"
        )

    print()
    print("=" * 60)


# ============================================================================
# BUILD DATASET
# ============================================================================

def cmd_build_dataset(
    args,
) -> None:
    """
    Phase 2 dataset construction.

    dataset_builder remains responsible for feature extraction
    and serialization.
    """

    from dataset_builder import build_dataset

    try:

        build_dataset(
            log_path=args.log
        )

    except TypeError:

        logger.warning(
            "dataset_builder.build_dataset() "
            "does not accept log_path. "
            "Using compatibility mode."
        )

        build_dataset()


# ============================================================================
# PROFILE
# ============================================================================

def cmd_profile(
    args,
) -> None:
    """
    Manage behavioral profile.
    """

    from profile_engine import (
        cmd_create,
        cmd_show,
    )

    if args.profile_command == "create":

        cmd_create(
            args
        )

    elif args.profile_command == "show":

        cmd_show(
            args
        )

    else:

        print(
            "[ERROR] Unknown profile subcommand.",
            file=sys.stderr,
        )

        sys.exit(1)


# ============================================================================
# PHASE 3 MODEL COMMANDS
# ============================================================================

def cmd_train_model(args) -> None:
    """Train only on the real normalized events selected by ``--log``."""
    from profile_engine import load_profile
    from ml_anomaly_detector import MLUnavailableError, train_model
    events, malformed = load_events(args.log)
    if malformed:
        print(f"[WARNING] {malformed} malformed event lines skipped.")
    try:
        profile = load_profile()
    except Exception as exc:
        print(f"[WARNING] Could not load profile: {exc}")
        profile = None
    if not events:
        raise RuntimeError("No real BootGuard observations are available for ML training.")
    print("[INFO] Building versioned Phase 3 ML feature matrix...")
    try:
        metadata = train_model(events, profile, _load_system_context(events))
    except MLUnavailableError as exc:
        raise RuntimeError(f"ML training unavailable: {exc}") from exc
    print("[OK] Isolation Forest trained from REAL_BOOTGUARD_DATA.")
    print(f"     Training observations: {metadata['training_event_count']}")
    print(f"     Feature schema: v{metadata['feature_schema_version']} ({len(metadata['feature_names'])} features)")
    print(f"     Confidence: {metadata['confidence']} (not an attack probability)")


def cmd_model_info(args) -> None:
    """Show model metadata without reading or altering production evidence."""
    from ml_anomaly_detector import MLUnavailableError, load_model
    try:
        _, metadata = load_model()
    except MLUnavailableError as exc:
        print(f"ML status: UNAVAILABLE\nReason: {exc}")
        return
    print("ML status: AVAILABLE")
    print(f"Model: {metadata['model_type']} v{metadata['model_version']}")
    print(f"Feature schema: v{metadata['feature_schema_version']}")
    print(f"Training observations: {metadata['training_event_count']}")
    print(f"Training source: {metadata['training_source']}")
    print(f"Confidence: {metadata['confidence']}")


def _phase3_results(args):
    """Shared read-only analysis for timeline and trust commands."""
    from anomaly_detector import analyze_events
    from feature_engine import extract_features_with_context
    from ml_anomaly_detector import combine_rule_and_ml
    from profile_engine import load_profile
    events, _ = load_events(args.log)
    try: profile = load_profile()
    except Exception: profile = None
    context = _load_system_context(events) if events else None
    results, _ = analyze_events(events, profile, system_context=context)
    combine_rule_and_ml(results, extract_features_with_context(events, system_context=context), profile)
    return events, results


def cmd_capabilities(args) -> None:
    from capabilities import collect_capabilities
    import json
    print(json.dumps(collect_capabilities(), indent=2))


def cmd_timeline(args) -> None:
    from timeline_engine import build_timeline, save_timeline
    events, results = _phase3_results(args)
    path = save_timeline(build_timeline(events, results))
    print(f"Timeline written: {path}")


def cmd_trust(args) -> None:
    from capabilities import collect_capabilities
    from trust_score import calculate_trust_score
    try:
        from bootguard_monitor_new import load_baseline, verify_baseline_self_hash
        baseline_healthy = verify_baseline_self_hash(load_baseline())
    except Exception:
        baseline_healthy = False
    _, results = _phase3_results(args)
    import json
    print(json.dumps(calculate_trust_score(results, baseline_healthy, collect_capabilities()), indent=2))


# ============================================================================
# ANALYZE
# ============================================================================

def cmd_analyze(
    args,
) -> None:
    """
    Run Phase 2 anomaly detection.

    Pipeline:

        events
          |
          v
        behavioral profile
          |
          v
        system context
          |
          v
        anomaly detector
          |
          v
        results
    """

    from anomaly_detector import (
        analyze_events,
    )

    from profile_engine import (
        load_profile,
    )

    # ------------------------------------------------------------------
    # Load events
    # ------------------------------------------------------------------

    events, malformed = load_events(
        args.log
    )

    if not events:

        print(
            "[INFO] No events to analyze."
        )

        return

    if malformed:

        print(
            f"[WARNING] {malformed} malformed "
            f"event lines skipped."
        )

    print(
        f"[INFO] Loaded {len(events)} "
        f"BootGuard events."
    )

    # ------------------------------------------------------------------
    # Load profile
    # ------------------------------------------------------------------

    try:

        profile = load_profile()

    except Exception as exc:

        print(
            f"[WARNING] Could not load profile: {exc}"
        )

        profile = None

    if profile:

        print(
            "[OK] Behavioral profile loaded "
            f"(version "
            f"{profile.get('profile_version', 'unknown')})."
        )

    else:

        print(
            "[INFO] No behavioral profile found."
        )

        print(
            "       Create one with:"
        )

        print(
            "       sudo python3 "
            "security_analyzer_new.py "
            "profile create"
        )

    # ------------------------------------------------------------------
    # Collect real system context
    # ------------------------------------------------------------------

    print()

    system_context = _load_system_context(
        events
    )

    _print_context_summary(
        system_context
    )

    # ------------------------------------------------------------------
    # Anomaly detection
    #
    # The current anomaly_detector API receives:
    #
    #     events
    #     profile
    #
    # Contextual feature integration remains handled by the
    # feature/correlation pipeline.
    # ------------------------------------------------------------------

    anomaly_results, sequence_findings = analyze_events(
        events, profile, system_context=system_context
    )

    from feature_engine import extract_features_with_context
    from ml_anomaly_detector import combine_rule_and_ml
    combine_rule_and_ml(
        anomaly_results,
        extract_features_with_context(events, system_context=system_context),
        profile,
    )

    # ------------------------------------------------------------------
    # Count classifications
    # ------------------------------------------------------------------

    normal = sum(
        1
        for result in anomaly_results
        if result.classification == "NORMAL"
    )

    suspicious = sum(
        1
        for result in anomaly_results
        if result.classification == "SUSPICIOUS"
    )

    anomalous = sum(
        1
        for result in anomaly_results
        if result.classification == "ANOMALOUS"
    )

    # ------------------------------------------------------------------
    # Display
    # ------------------------------------------------------------------

    print()
    print("=" * 60)
    print(
        "  BOOTGUARD ANOMALY DETECTION RESULTS"
    )
    print("=" * 60)

    print(
        f"  Events analyzed  : {len(events)}"
    )

    print(
        f"  Normal           : {normal}"
    )

    print(
        f"  Suspicious       : {suspicious}"
    )

    print(
        f"  Anomalous        : {anomalous}"
    )

    # ------------------------------------------------------------------
    # Sequence findings
    # ------------------------------------------------------------------

    if sequence_findings:

        print()

        print(
            "  Suspicious Sequences Detected: "
            f"{len(sequence_findings)}"
        )

        for finding in sequence_findings:

            print(
                f"    [{finding.get('type')}] "
                f"{finding.get('description', '')}"
            )

    # ------------------------------------------------------------------
    # Non-normal findings
    # ------------------------------------------------------------------

    non_normal = [
        result
        for result in anomaly_results
        if result.classification != "NORMAL"
    ]

    if non_normal:

        print()

        print(
            "  Non-Normal Findings:"
        )

        print(
            "-" * 60
        )

        for result in sorted(
            non_normal,
            key=lambda r: r.score,
            reverse=True,
        ):

            print(
                f"  [{result.classification:10}] "
                f"score={result.score:3}  "
                f"{result.path}"
            )

            for reason in result.reasons[:2]:

                print(
                    f"                   • {reason}"
                )

    else:

        print()

        print(
            "  No suspicious or anomalous findings detected."
        )

    print()

    print(
        "  For the complete report run:"
    )

    print(
        "  sudo python3 "
        "security_analyzer_new.py report"
    )

    print()

    print(
        "=" * 60
    )


# ============================================================================
# REPORT
# ============================================================================

def cmd_report(
    args,
) -> None:
    """
    Generate the complete BootGuard security report.

    Outputs:

        security_report.json
        security_report.txt
    """

    from anomaly_detector import (
        analyze_events,
    )

    from explainability import (
        explain_all,
    )

    from profile_engine import (
        load_profile,
    )

    from report_generator import (
        generate_reports,
    )

    # ------------------------------------------------------------------
    # Load events
    # ------------------------------------------------------------------

    events, malformed = load_events(
        args.log
    )

    if not events:

        print(
            "[INFO] No events to report on."
        )

        return

    if malformed:

        print(
            f"[WARNING] {malformed} malformed "
            f"event lines skipped."
        )

    print(
        f"[INFO] Loaded {len(events)} "
        f"BootGuard events."
    )

    # ------------------------------------------------------------------
    # Load profile
    # ------------------------------------------------------------------

    try:

        profile = load_profile()

    except Exception as exc:

        print(
            f"[WARNING] Could not load profile: {exc}"
        )

        profile = None

    # ------------------------------------------------------------------
    # Collect real system context
    # ------------------------------------------------------------------

    print()

    print(
        "[INFO] Collecting Phase 2 system context..."
    )

    system_context = _load_system_context(
        events
    )

    _print_context_summary(
        system_context
    )

    # ------------------------------------------------------------------
    # Anomaly detection
    # ------------------------------------------------------------------

    anomaly_results, sequence_findings = analyze_events(
        events,
        profile,
        system_context=system_context,
    )

    from feature_engine import extract_features_with_context
    from ml_anomaly_detector import combine_rule_and_ml
    combine_rule_and_ml(
        anomaly_results,
        extract_features_with_context(events, system_context=system_context),
        profile,
    )

    # ------------------------------------------------------------------
    # Build event lookup
    # ------------------------------------------------------------------

    events_by_id = {
        event.event_id: event
        for event in events
        if event.event_id
    }

    # ------------------------------------------------------------------
    # Explain results
    # ------------------------------------------------------------------

    findings = explain_all(
        anomaly_results,
        events_by_id,
        profile,
    )

    # ------------------------------------------------------------------
    # Generate reports
    # ------------------------------------------------------------------

    json_path, txt_path = generate_reports(
        events,
        anomaly_results,
        findings,
        sequence_findings,
        profile,
    )

    # ------------------------------------------------------------------
    # Counts
    # ------------------------------------------------------------------

    normal = sum(
        1
        for result in anomaly_results
        if result.classification == "NORMAL"
    )

    suspicious = sum(
        1
        for result in anomaly_results
        if result.classification == "SUSPICIOUS"
    )

    anomalous = sum(
        1
        for result in anomaly_results
        if result.classification == "ANOMALOUS"
    )

    # ------------------------------------------------------------------
    # Report status
    # ------------------------------------------------------------------

    print()

    print("=" * 60)

    print(
        "  BOOTGUARD SECURITY REPORT GENERATED"
    )

    print("=" * 60)

    print(
        f"  Events analyzed  : {len(events)}"
    )

    print(
        f"  Normal           : {normal}"
    )

    print(
        f"  Suspicious       : {suspicious}"
    )

    print(
        f"  Anomalous        : {anomalous}"
    )

    print(
        f"  Findings         : {len(findings)}"
    )

    print(
        f"  Sequences        : {len(sequence_findings)}"
    )

    print()

    print(
        f"  JSON report : {json_path}"
    )

    print(
        f"  Text report : {txt_path}"
    )

    print()

    # ------------------------------------------------------------------
    # Print text report
    # ------------------------------------------------------------------

    try:

        print(
            txt_path.read_text(
                encoding="utf-8"
            )
        )

    except OSError as exc:

        print(
            "[WARNING] Could not read "
            f"text report: {exc}"
        )

    print(
        "=" * 60
    )


# ============================================================================
# CLI
# ============================================================================

def main() -> None:
    """
    Main BootGuard CLI entry point.
    """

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

    # ------------------------------------------------------------------
    # Global arguments
    # ------------------------------------------------------------------

    parser.add_argument(
        "--log",
        type=Path,
        default=EVENT_LOG,
        help=(
            "Path to events.jsonl "
            f"(default: {EVENT_LOG})"
        ),
    )

    # ------------------------------------------------------------------
    # Main commands
    # ------------------------------------------------------------------

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    # ------------------------------------------------------------------
    # summary
    # ------------------------------------------------------------------

    subparsers.add_parser(
        "summary",
        help=(
            "Phase 1: quick event log summary"
        ),
    )

    # ------------------------------------------------------------------
    # build-dataset
    # ------------------------------------------------------------------

    subparsers.add_parser(
        "build-dataset",
        help=(
            "Phase 2: extract features and "
            "build security dataset"
        ),
    )

    subparsers.add_parser("train-model", help="Phase 3: train Isolation Forest from real observations")
    subparsers.add_parser("model-info", help="Phase 3: show ML model metadata")
    subparsers.add_parser("capabilities", help="Show detected Secure Boot, TPM, IMA, and OS capabilities")
    subparsers.add_parser("timeline", help="Build a machine-readable security timeline")
    subparsers.add_parser("trust", help="Show deterministic Boot Trust Score")

    # ------------------------------------------------------------------
    # profile
    # ------------------------------------------------------------------

    profile_parser = subparsers.add_parser(
        "profile",
        help=(
            "Phase 2: manage behavioral profile"
        ),
    )

    profile_sub = profile_parser.add_subparsers(
        dest="profile_command",
        required=True,
    )

    # ------------------------------------------------------------------
    # profile create
    # ------------------------------------------------------------------

    profile_create = profile_sub.add_parser(
        "create",
        help="Create behavioral profile",
    )

    profile_create.add_argument(
        "--since",
        type=str,
        default=None,
        help=(
            "Include events at or after "
            "this ISO 8601 datetime"
        ),
    )

    profile_create.add_argument(
        "--until",
        type=str,
        default=None,
        help=(
            "Include events before "
            "this ISO 8601 datetime"
        ),
    )

    # ------------------------------------------------------------------
    # profile show
    # ------------------------------------------------------------------

    profile_sub.add_parser(
        "show",
        help="Show current behavioral profile",
    )

    # ------------------------------------------------------------------
    # analyze
    # ------------------------------------------------------------------

    subparsers.add_parser(
        "analyze",
        help=(
            "Phase 2: run anomaly detection"
        ),
    )

    # ------------------------------------------------------------------
    # report
    # ------------------------------------------------------------------

    subparsers.add_parser(
        "report",
        help=(
            "Phase 2: generate full security report"
        ),
    )

    # ------------------------------------------------------------------
    # Parse
    # ------------------------------------------------------------------

    args = parser.parse_args()

    # ------------------------------------------------------------------
    # Dispatch
    # ------------------------------------------------------------------

    dispatch = {
        "summary": cmd_summary,
        "build-dataset": cmd_build_dataset,
        "train-model": cmd_train_model,
        "model-info": cmd_model_info,
        "capabilities": cmd_capabilities,
        "timeline": cmd_timeline,
        "trust": cmd_trust,
        "profile": cmd_profile,
        "analyze": cmd_analyze,
        "report": cmd_report,
    }

    handler = dispatch.get(
        args.command
    )

    if handler:

        try:

            handler(
                args
            )

        except KeyboardInterrupt:

            print(
                "\n[INFO] Operation interrupted."
            )

            sys.exit(130)

        except Exception as exc:

            logger.exception(
                "BootGuard command failed."
            )

            print(
                f"[ERROR] {exc}",
                file=sys.stderr,
            )

            sys.exit(1)

    else:

        parser.print_help()

        sys.exit(1)


# ============================================================================
# ENTRY POINT
# ============================================================================

if __name__ == "__main__":

    main()
