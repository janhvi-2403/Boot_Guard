
#!/usr/bin/env python3
"""
BootGuard Security Analysis Engine
===================================

Phase 2 orchestration layer for BootGuard.

Responsibilities:
    1. Load real SecurityEvent objects from event_loader.py
    2. Load the established behavioral profile
    3. Run deterministic anomaly detection
    4. Generate explainable findings
    5. Generate machine-readable and human-readable reports
    6. Print a concise analysis summary

Architecture:

    BootGuard Monitor
          |
          v
    events.jsonl
          |
          v
    event_loader.py
          |
          v
    bootguard_engine.py
          |
          +--> profile_engine.py
          |
          +--> anomaly_detector.py
          |
          +--> explainability.py
          |
          +--> report_generator.py
          |
          v
    security_report.json
    security_report.txt

Security principles:
    - Only real SecurityEvent data is analyzed.
    - No synthetic events are generated.
    - No automatic remediation is performed.
    - Evidence-strength scores are not probabilities.
    - "ANOMALOUS" means unusual behavior, not confirmed malware.
    - Integrity verification remains the responsibility of the monitor.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Optional

from anomaly_detector import (
    AnomalyResult,
    analyze_events,
    summarize_results,
)
from event_loader import SecurityEvent
from explainability import Finding, explain_all
from report_generator import (
    REPORT_JSON,
    REPORT_TXT,
    generate_reports,
)

logger = logging.getLogger("bootguard.engine")


# ---------------------------------------------------------------------------
# Default paths
# ---------------------------------------------------------------------------

EVENT_LOG = Path("/var/log/bootguard/events.jsonl")
PROFILE_FILE = Path("/var/lib/bootguard/behavioral_profile.json")


# ---------------------------------------------------------------------------
# Event loading
# ---------------------------------------------------------------------------

def load_security_events(
    event_log: Path = EVENT_LOG,
) -> list[SecurityEvent]:
    """
    Load real BootGuard SecurityEvent objects from JSONL.

    The event_loader module remains the source of truth for parsing
    SecurityEvent records.

    Args:
        event_log:
            Path to BootGuard JSONL security event log.

    Returns:
        List of parsed SecurityEvent objects.

    Raises:
        FileNotFoundError:
            If the event log does not exist.
        ValueError:
            If event data cannot be parsed.
    """

    if not event_log.exists():
        raise FileNotFoundError(
            f"Security event log not found: {event_log}\n"
            "Start BootGuard monitor first so real events can be collected."
        )

    logger.info("Loading security events from %s", event_log)

    # ------------------------------------------------------------------
    # Preferred interface:
    # use event_loader's public loading function if available.
    #
    # We intentionally keep the import dynamic so the engine remains
    # compatible with the existing event_loader implementation.
    # ------------------------------------------------------------------

    try:
        from event_loader import load_events
    except ImportError:
        load_events = None

    if load_events is not None:
        events = load_events(event_log)

        if events is None:
            return []

        logger.info("Loaded %d security events.", len(events))
        return list(events)

    # ------------------------------------------------------------------
    # Compatibility fallback.
    #
    # This allows the engine to work even if event_loader.py currently
    # exposes SecurityEvent but does not yet expose load_events().
    #
    # The actual SecurityEvent constructor is used rather than creating
    # fake events.
    # ------------------------------------------------------------------

    events: list[SecurityEvent] = []

    with event_log.open("r", encoding="utf-8") as fh:

        for line_number, line in enumerate(fh, 1):

            line = line.strip()

            if not line:
                continue

            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                logger.warning(
                    "Skipping invalid JSONL record at line %d: %s",
                    line_number,
                    exc,
                )
                continue

            try:
                event = _security_event_from_dict(raw)
            except Exception as exc:
                logger.warning(
                    "Skipping invalid security event at line %d: %s",
                    line_number,
                    exc,
                )
                continue

            events.append(event)

    logger.info("Loaded %d security events.", len(events))

    return events


def _security_event_from_dict(data: dict) -> SecurityEvent:
    """
    Compatibility constructor for SecurityEvent.

    This function maps the JSONL schema generated by
    bootguard_monitor_new.py into SecurityEvent.

    It supports both:
        - direct top-level fields
        - nested result fields where applicable
    """

    from datetime import datetime, timezone

    timestamp_raw = data.get("timestamp")

    if timestamp_raw:
        timestamp = datetime.fromisoformat(
            timestamp_raw.replace("Z", "+00:00")
        )
    else:
        timestamp = datetime.now(timezone.utc)

    # Ensure timezone-aware timestamp.
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return SecurityEvent(
        event_id=str(data.get("event_id", "")),
        timestamp=timestamp,
        event_type=str(data.get("event_type", "")),
        events=list(data.get("events", [])),
        path=str(data.get("path", "")),
        integrity_status=str(
            data.get("integrity_status", "")
        ),
        expected_sha256=data.get("expected_sha256"),
        actual_sha256=data.get("actual_sha256"),
        risk=str(data.get("risk", "")),
        risk_score=int(data.get("risk_score", 0)),
        reason=str(data.get("reason", "")),
        source=str(data.get("source", "")),
    )


# ---------------------------------------------------------------------------
# Profile loading
# ---------------------------------------------------------------------------

def load_behavioral_profile(
    profile_file: Path = PROFILE_FILE,
) -> Optional[dict]:
    """
    Load the established BootGuard behavioral profile.

    The profile is optional.

    If it is unavailable, anomaly detection still operates using
    integrity/event rules that do not require a profile.

    Returns:
        Profile dictionary or None.
    """

    if not profile_file.exists():
        logger.warning(
            "Behavioral profile not found: %s",
            profile_file,
        )
        logger.warning(
            "Profile-dependent rules R4, R5, R8 and R9 "
            "will not be applied."
        )
        return None

    try:
        with profile_file.open("r", encoding="utf-8") as fh:
            profile = json.load(fh)
    except json.JSONDecodeError as exc:
        logger.error(
            "Behavioral profile is invalid JSON: %s",
            exc,
        )
        return None
    except OSError as exc:
        logger.error(
            "Cannot read behavioral profile: %s",
            exc,
        )
        return None

    if not isinstance(profile, dict):
        logger.error(
            "Behavioral profile root must be a JSON object."
        )
        return None

    logger.info(
        "Behavioral profile loaded: version=%s, source_events=%s",
        profile.get("profile_version", "unknown"),
        profile.get("source_event_count", "unknown"),
    )

    return profile


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def run_analysis(
    events: list[SecurityEvent],
    profile: Optional[dict],
) -> tuple[
    list[AnomalyResult],
    list[dict],
    list[Finding],
]:
    """
    Execute the complete Phase 2 analysis pipeline.

    Returns:
        (
            anomaly_results,
            sequence_findings,
            explainable_findings
        )
    """

    if not events:
        logger.warning(
            "No security events available for analysis."
        )
        return [], [], []

    logger.info(
        "Starting deterministic anomaly analysis on %d events.",
        len(events),
    )

    # ------------------------------------------------------------------
    # Step 1 — anomaly detection
    # ------------------------------------------------------------------

    anomaly_results, sequence_findings = analyze_events(
        events=events,
        profile=profile,
    )

    logger.info(
        "Anomaly analysis complete: %d results, %d sequence findings.",
        len(anomaly_results),
        len(sequence_findings),
    )

    # ------------------------------------------------------------------
    # Step 2 — map event IDs to SecurityEvent objects
    # ------------------------------------------------------------------

    events_by_id: dict[str, SecurityEvent] = {
        event.event_id: event
        for event in events
        if event.event_id
    }

    # ------------------------------------------------------------------
    # Step 3 — explain suspicious/anomalous findings
    # ------------------------------------------------------------------

    findings = explain_all(
        anomaly_results=anomaly_results,
        events_by_id=events_by_id,
        profile=profile,
        min_classification="SUSPICIOUS",
    )

    logger.info(
        "Explainability processing complete: %d findings.",
        len(findings),
    )

    return anomaly_results, sequence_findings, findings


# ---------------------------------------------------------------------------
# Console summary
# ---------------------------------------------------------------------------

def print_summary(
    events: list[SecurityEvent],
    results: list[AnomalyResult],
    findings: list[Finding],
    sequence_findings: list[dict],
) -> None:
    """
    Print a concise Phase 2 analysis summary.
    """

    summary = summarize_results(results)

    print()
    print("=" * 70)
    print("             BOOTGUARD SECURITY ANALYSIS")
    print("=" * 70)

    print()
    print("  ANALYSIS")
    print("  " + "-" * 64)

    print(
        f"  Events analyzed       : "
        f"{summary['total_events']}"
    )

    print(
        f"  Normal                : "
        f"{summary['normal']}"
    )

    print(
        f"  Suspicious            : "
        f"{summary['suspicious']}"
    )

    print(
        f"  Anomalous             : "
        f"{summary['anomalous']}"
    )

    print(
        f"  Sequence findings     : "
        f"{len(sequence_findings)}"
    )

    print(
        f"  Explained findings    : "
        f"{len(findings)}"
    )

    # ------------------------------------------------------------------
    # Classification status
    # ------------------------------------------------------------------

    print()
    print("  SECURITY STATUS")
    print("  " + "-" * 64)

    if summary["anomalous"] > 0:
        print(
            "  [ANOMALOUS] Unusual boot-integrity behavior requires review."
        )
    elif summary["suspicious"] > 0:
        print(
            "  [SUSPICIOUS] Security-relevant activity requires review."
        )
    else:
        print(
            "  [NORMAL] No suspicious or anomalous behavior detected."
        )

    # ------------------------------------------------------------------
    # Rule distribution
    # ------------------------------------------------------------------

    rule_counts = summary["rule_trigger_counts"]

    if rule_counts:

        print()
        print("  RULE TRIGGERS")
        print("  " + "-" * 64)

        for rule_id, count in sorted(
            rule_counts.items(),
            key=lambda item: (
                -item[1],
                item[0],
            ),
        ):
            print(
                f"  {rule_id:5} : {count}"
            )

    # ------------------------------------------------------------------
    # Highest evidence findings
    # ------------------------------------------------------------------

    if findings:

        print()
        print("  TOP FINDINGS")
        print("  " + "-" * 64)

        for index, finding in enumerate(
            findings[:5],
            1,
        ):
            print(
                f"  #{index} "
                f"[{finding.classification}] "
                f"{finding.evidence_strength}/100"
            )

            print(
                f"      Path      : {finding.where}"
            )

            print(
                f"      Component : {finding.component}"
            )

            print(
                f"      What      : {finding.what}"
            )

    print()
    print("=" * 70)
    print(
        "  Evidence scores are rule-based severity indicators, "
        "not probabilities."
    )
    print(
        "  ANOMALOUS does not mean confirmed malware."
    )
    print(
        "  No automatic remediation was performed."
    )
    print("=" * 70)
    print()


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def generate_security_reports(
    events: list[SecurityEvent],
    results: list[AnomalyResult],
    findings: list[Finding],
    sequence_findings: list[dict],
    profile: Optional[dict],
    json_path: Path = REPORT_JSON,
    txt_path: Path = REPORT_TXT,
) -> tuple[Path, Path]:
    """
    Generate the final machine-readable and human-readable reports.
    """

    logger.info("Generating BootGuard security reports.")

    paths = generate_reports(
        events=events,
        anomaly_results=results,
        findings=findings,
        sequence_findings=sequence_findings,
        profile=profile,
        json_path=json_path,
        txt_path=txt_path,
    )

    logger.info(
        "Reports generated successfully: JSON=%s TXT=%s",
        paths[0],
        paths[1],
    )

    return paths


# ---------------------------------------------------------------------------
# Complete pipeline
# ---------------------------------------------------------------------------

def execute(
    event_log: Path = EVENT_LOG,
    profile_file: Path = PROFILE_FILE,
    json_path: Path = REPORT_JSON,
    txt_path: Path = REPORT_TXT,
) -> tuple[Path, Path]:
    """
    Execute the complete BootGuard Phase 2 analysis pipeline.

    Pipeline:

        events.jsonl
             ↓
        SecurityEvent objects
             ↓
        behavioral profile
             ↓
        anomaly detector
             ↓
        explainability
             ↓
        report generator
             ↓
        security_report.json
        security_report.txt

    Returns:
        Paths to generated JSON and text reports.
    """

    logger.info("=" * 70)
    logger.info("BootGuard Phase 2 Security Analysis Engine starting")
    logger.info("=" * 70)

    # ------------------------------------------------------------------
    # 1. Load events
    # ------------------------------------------------------------------

    events = load_security_events(event_log)

    if not events:
        logger.warning(
            "No events available. Generating an empty analysis report."
        )

    # ------------------------------------------------------------------
    # 2. Load behavioral profile
    # ------------------------------------------------------------------

    profile = load_behavioral_profile(profile_file)

    # ------------------------------------------------------------------
    # 3. Run analysis
    # ------------------------------------------------------------------

    results, sequence_findings, findings = run_analysis(
        events=events,
        profile=profile,
    )

    # ------------------------------------------------------------------
    # 4. Generate reports
    # ------------------------------------------------------------------

    report_paths = generate_security_reports(
        events=events,
        results=results,
        findings=findings,
        sequence_findings=sequence_findings,
        profile=profile,
        json_path=json_path,
        txt_path=txt_path,
    )

    # ------------------------------------------------------------------
    # 5. Console summary
    # ------------------------------------------------------------------

    print_summary(
        events=events,
        results=results,
        findings=findings,
        sequence_findings=sequence_findings,
    )

    logger.info(
        "BootGuard Phase 2 analysis completed successfully."
    )

    return report_paths


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_argument_parser() -> argparse.ArgumentParser:
    """Create the BootGuard engine command-line interface."""

    parser = argparse.ArgumentParser(
        description=(
            "BootGuard Phase 2 deterministic security analysis engine."
        )
    )

    parser.add_argument(
        "--events",
        type=Path,
        default=EVENT_LOG,
        help=(
            "BootGuard JSONL event log "
            f"(default: {EVENT_LOG})"
        ),
    )

    parser.add_argument(
        "--profile",
        type=Path,
        default=PROFILE_FILE,
        help=(
            "Behavioral profile JSON "
            f"(default: {PROFILE_FILE})"
        ),
    )

    parser.add_argument(
        "--json-report",
        type=Path,
        default=REPORT_JSON,
        help=(
            "Output JSON report "
            f"(default: {REPORT_JSON})"
        ),
    )

    parser.add_argument(
        "--text-report",
        type=Path,
        default=REPORT_TXT,
        help=(
            "Output text report "
            f"(default: {REPORT_TXT})"
        ),
    )

    return parser


def main() -> None:
    """
    CLI entry point.
    """

    parser = build_argument_parser()
    args = parser.parse_args()

    try:

        json_path, txt_path = execute(
            event_log=args.events,
            profile_file=args.profile,
            json_path=args.json_report,
            txt_path=args.text_report,
        )

        print(
            f"[OK] JSON report : {json_path}"
        )

        print(
            f"[OK] Text report : {txt_path}"
        )

    except FileNotFoundError as exc:

        logger.critical(
            "%s",
            exc,
        )

        sys.exit(1)

    except KeyboardInterrupt:

        print()
        print(
            "[STOP] BootGuard analysis interrupted by user."
        )

        sys.exit(130)

    except Exception as exc:

        logger.exception(
            "BootGuard analysis failed: %s",
            exc,
        )

        sys.exit(1)


if __name__ == "__main__":
    main()

