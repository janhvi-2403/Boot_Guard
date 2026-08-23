#!/usr/bin/env python3
"""
BootGuard Anomaly Detector
============================
Detects anomalous boot-integrity behavior by comparing current events
against an explicitly established behavioral profile.

Detection methodology — transparent rule-based scoring:
  No neural networks, no ML black boxes, no fabricated confidence.
  Every score contribution is documented and explainable.

Classification:
  NORMAL     — score < SUSPICIOUS_THRESHOLD
  SUSPICIOUS — SUSPICIOUS_THRESHOLD ≤ score < ANOMALOUS_THRESHOLD
  ANOMALOUS  — score ≥ ANOMALOUS_THRESHOLD

Score is an "evidence strength" indicator (0–100), NOT a probability.
It aggregates weighted rule contributions. The word "confidence" is
avoided because it implies statistical calibration we do not have.

Rules implemented:
  R1  Protected file modified             (+40 base, +20 if critical path)
  R2  Protected file missing              (+45 base, +20 if critical path)
  R3  Hash error on protected file        (+30 — cannot verify integrity)
  R4  Component rarity                    (+15 if component rare in profile)
  R5  Path rarity                         (+10 if path rare in profile)
  R6  Repeated modification               (+10 per repeat beyond 1st)
  R7  Burst activity                      (+20 if burst flag set)
  R8  Unusual hour                        (+10 if hour absent from profile)
  R9  Risk escalation                     (+15 if CRITICAL/HIGH after profile shows mostly LOW)
  R10 CREATE→MODIFY→DELETE sequence       (+25 if detected on same protected path)
  R11 Multiple protected files modified   (+20 if >1 protected file affected in window)
  R12 OVERFLOW event                      (+35 — events may have been missed)
"""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from event_loader import SecurityEvent
from feature_engine import (
    BURST_THRESHOLD,
    BURST_WINDOW_SECONDS,
    classify_component,
    is_protected,
)

logger = logging.getLogger("bootguard.anomaly_detector")

# ---------------------------------------------------------------------------
# Classification thresholds
# ---------------------------------------------------------------------------

SUSPICIOUS_THRESHOLD = 25
ANOMALOUS_THRESHOLD = 55

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass
class RuleContribution:
    """A single rule's contribution to an anomaly score."""
    rule_id: str
    rule_name: str
    contribution: int
    detail: str


@dataclass
class AnomalyResult:
    """
    Full anomaly detection result for a single event or event sequence.

    Fields:
      classification:  NORMAL | SUSPICIOUS | ANOMALOUS
      score:           0–100 evidence strength (not a probability)
      event_id:        The triggering event's ID (empty for sequence results)
      path:            The affected /boot path
      timestamp_iso:   When it happened
      rules_triggered: List of RuleContribution objects
      reasons:         Human-readable reason strings (for reporting/explainability)
    """
    classification: str
    score: int
    event_id: str
    path: str
    timestamp_iso: str
    rules_triggered: list[RuleContribution] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Sequence detector
# ---------------------------------------------------------------------------

SEQUENCE_WINDOW_SECONDS = 300   # 5 minutes for sequence detection


def detect_sequences(
    events: list[SecurityEvent],
    window_seconds: int = SEQUENCE_WINDOW_SECONDS,
) -> list[dict]:
    """
    Detect suspicious event sequences on protected files.

    Patterns detected:
      - CREATE → MODIFY → DELETE on the same path (within window)
      - Multiple protected files modified within window
      - Protected file modified then deleted within window

    Returns list of sequence finding dicts.
    """
    findings = []
    sorted_events = sorted(events, key=lambda e: e.timestamp)

    # Group events by path
    path_events: defaultdict[str, list[SecurityEvent]] = defaultdict(list)
    for ev in sorted_events:
        if ev.path:
            path_events[ev.path].append(ev)

    # Pattern 1: CREATE → MODIFY → DELETE on same path
    for path, path_evs in path_events.items():
        if not is_protected(path):
            continue

        statuses_seen = [e.integrity_status for e in path_evs]
        ops_seen = []
        for ev in path_evs:
            ops_seen.extend(ev.events)

        has_create = "CREATE" in ops_seen
        has_modify = "MODIFY" in ops_seen or "MODIFIED" in statuses_seen
        has_delete = "DELETE" in ops_seen or "DELETE_SELF" in ops_seen or "MISSING" in statuses_seen

        if has_create and has_modify and has_delete:
            # Check they're within the time window
            times = [e.timestamp for e in path_evs]
            span = (max(times) - min(times)).total_seconds()
            if span <= window_seconds:
                findings.append({
                    "type": "CREATE_MODIFY_DELETE_SEQUENCE",
                    "path": path,
                    "description": (
                        f"Protected file {path} experienced CREATE→MODIFY→DELETE "
                        f"within {span:.0f}s. This pattern is unusual and warrants investigation."
                    ),
                    "score_contribution": 25,
                })

    # Pattern 2: Multiple protected files modified in short window
    protected_modified = [
        e for e in sorted_events
        if is_protected(e.path) and e.integrity_status == "MODIFIED"
    ]
    if len(protected_modified) > 1:
        # Check any pair within window
        for i in range(len(protected_modified)):
            for j in range(i + 1, len(protected_modified)):
                span = abs(
                    (protected_modified[j].timestamp - protected_modified[i].timestamp).total_seconds()
                )
                if span <= window_seconds:
                    paths_affected = {protected_modified[i].path, protected_modified[j].path}
                    findings.append({
                        "type": "MULTIPLE_PROTECTED_MODIFICATIONS",
                        "paths": sorted(paths_affected),
                        "description": (
                            f"{len(paths_affected)} protected boot files modified "
                            f"within {span:.0f}s of each other."
                        ),
                        "score_contribution": 20,
                    })
                    break  # one finding is enough
            else:
                continue
            break

    # Pattern 3: Protected file modified then deleted
    for path, path_evs in path_events.items():
        if not is_protected(path):
            continue

        modify_times = [
            e.timestamp for e in path_evs if e.integrity_status == "MODIFIED"
        ]
        delete_times = [
            e.timestamp for e in path_evs
            if e.integrity_status == "MISSING"
            or "DELETE" in e.events
            or "DELETE_SELF" in e.events
        ]

        if modify_times and delete_times:
            earliest_mod = min(modify_times)
            earliest_del = min(delete_times)
            if earliest_del > earliest_mod:
                span = (earliest_del - earliest_mod).total_seconds()
                if span <= window_seconds:
                    findings.append({
                        "type": "MODIFY_THEN_DELETE_PROTECTED",
                        "path": path,
                        "description": (
                            f"Protected file {path} was modified then deleted "
                            f"within {span:.0f}s."
                        ),
                        "score_contribution": 30,
                    })

    return findings


# ---------------------------------------------------------------------------
# Per-event anomaly scoring
# ---------------------------------------------------------------------------

def score_event(
    event: SecurityEvent,
    profile: Optional[dict],
    path_modify_counts: Counter,
    path_burst_flags: dict[str, bool],
    sequence_findings: list[dict],
) -> AnomalyResult:
    """
    Score a single event against the behavioral profile.

    Args:
        event:              The event to score.
        profile:            Behavioral profile dict (may be None — profile-less mode).
        path_modify_counts: Running count of MODIFIED events per path so far.
        path_burst_flags:   Per-path burst flags from feature engine.
        sequence_findings:  Pre-computed sequence findings for context.

    Returns:
        AnomalyResult with classification, score, and evidence.
    """
    score = 0
    rules: list[RuleContribution] = []

    path = event.path
    status = event.integrity_status
    risk = event.risk
    component = classify_component(path)
    protected = is_protected(path)

    # R1: Protected file modified
    if status == "MODIFIED" and protected:
        contribution = 40
        # Extra weight for critical paths
        if path == "/boot/grub/grub.cfg":
            contribution += 20
        elif path.startswith(("/boot/vmlinuz-", "/boot/initrd.img-")):
            contribution += 15
        rules.append(RuleContribution(
            "R1", "Protected file modified",
            contribution,
            f"Protected boot artifact '{path}' hash changed.",
        ))
        score += contribution

    # R2: Protected file missing
    elif status == "MISSING" and protected:
        contribution = 45
        if path == "/boot/grub/grub.cfg":
            contribution += 20
        elif path.startswith(("/boot/vmlinuz-", "/boot/initrd.img-")):
            contribution += 15
        rules.append(RuleContribution(
            "R2", "Protected file missing",
            contribution,
            f"Protected boot artifact '{path}' disappeared from filesystem.",
        ))
        score += contribution

    # R3: Hash error on protected file
    elif status == "HASH_ERROR" and protected:
        rules.append(RuleContribution(
            "R3", "Hash error on protected file",
            30,
            f"Cannot verify integrity of '{path}' — possible permission manipulation.",
        ))
        score += 30

    # R4: Component rarity (profile-based)
    if profile:
        profile_comp_dist = profile.get("component_distribution", {})
        comp_count_in_profile = profile_comp_dist.get(component, 0)
        if comp_count_in_profile <= 2 and component not in ("UNKNOWN", "OTHER_BOOT"):
            rules.append(RuleContribution(
                "R4", "Component rarely seen in profile",
                15,
                f"Component '{component}' appeared only {comp_count_in_profile}x "
                f"during the normal profile period.",
            ))
            score += 15

    # R5: Path rarity (profile-based)
    if profile:
        profile_path_counts = profile.get("path_event_counts", {})
        path_count_in_profile = profile_path_counts.get(path, 0)
        if path_count_in_profile <= 2 and status in ("MODIFIED", "MISSING"):
            rules.append(RuleContribution(
                "R5", "Path rarely modified in profile",
                10,
                f"Path '{path}' appeared only {path_count_in_profile}x "
                f"in the normal profile period.",
            ))
            score += 10

    # R6: Repeated modification of same path
    mod_count = path_modify_counts.get(path, 0)
    if mod_count > 1 and status == "MODIFIED":
        extra = min((mod_count - 1) * 10, 30)   # cap at 30
        rules.append(RuleContribution(
            "R6", "Repeated modification of same path",
            extra,
            f"Path '{path}' has been MODIFIED {mod_count}x in current analysis window.",
        ))
        score += extra

    # R7: Burst activity
    if path_burst_flags.get(path, False):
        rules.append(RuleContribution(
            "R7", "Burst activity detected",
            20,
            f"Burst of ≥{BURST_THRESHOLD} events on '{path}' "
            f"within {BURST_WINDOW_SECONDS}s.",
        ))
        score += 20

    # R8: Unusual hour (profile-based)
    if profile:
        profile_hours = profile.get("hour_distribution", {})
        hour_str = str(event.timestamp.hour)
        if hour_str not in profile_hours and profile_hours:
            rules.append(RuleContribution(
                "R8", "Activity at unusual hour",
                10,
                f"Activity at hour {event.timestamp.hour:02d}:xx UTC, "
                f"which was absent from the normal profile period.",
            ))
            score += 10

    # R9: Risk escalation beyond profile baseline
    if profile:
        profile_risk_dist = profile.get("risk_distribution", {})
        profile_total = sum(profile_risk_dist.values())
        profile_high_frac = (
            (profile_risk_dist.get("CRITICAL", 0) + profile_risk_dist.get("HIGH", 0))
            / max(profile_total, 1)
        )
        # If profile had < 10% high/critical events, but this event is high/critical
        if profile_high_frac < 0.10 and risk in ("CRITICAL", "HIGH"):
            rules.append(RuleContribution(
                "R9", "Risk level exceeds profile baseline",
                15,
                f"Event risk is {risk} but only {profile_high_frac:.1%} of "
                f"profile events were HIGH/CRITICAL.",
            ))
            score += 15

    # R12: Overflow event
    if "Q_OVERFLOW" in event.events or event.integrity_status == "OVERFLOW":
        rules.append(RuleContribution(
            "R12", "inotify queue overflow",
            35,
            "inotify event queue overflowed — filesystem events were lost. "
            "Integrity gaps exist in this monitoring window.",
        ))
        score += 35

    # Clamp to 100
    score = min(score, 100)

    # Determine classification
    if score >= ANOMALOUS_THRESHOLD:
        classification = "ANOMALOUS"
    elif score >= SUSPICIOUS_THRESHOLD:
        classification = "SUSPICIOUS"
    else:
        classification = "NORMAL"

    reasons = [r.detail for r in rules]

    return AnomalyResult(
        classification=classification,
        score=score,
        event_id=event.event_id or "",
        path=path,
        timestamp_iso=event.timestamp.isoformat(),
        rules_triggered=rules,
        reasons=reasons,
    )


# ---------------------------------------------------------------------------
# Batch analysis
# ---------------------------------------------------------------------------

def analyze_events(
    events: list[SecurityEvent],
    profile: Optional[dict] = None,
) -> tuple[list[AnomalyResult], list[dict]]:
    """
    Analyze a list of events and return per-event anomaly results plus
    sequence findings.

    Args:
        events:  List of SecurityEvent (any order).
        profile: Behavioral profile (may be None for profile-less mode).
                 Without a profile, R4/R5/R8/R9 rules are skipped.

    Returns:
        (anomaly_results, sequence_findings)
        anomaly_results: one AnomalyResult per event.
        sequence_findings: list of sequence finding dicts.
    """
    if not events:
        return [], []

    sorted_events = sorted(events, key=lambda e: e.timestamp)

    # Pre-compute burst flags and modify counts
    path_modify_counts: Counter[str] = Counter()
    path_timestamps: defaultdict[str, list[datetime]] = defaultdict(list)
    path_burst_flags: dict[str, bool] = {}

    for event in sorted_events:
        if event.integrity_status == "MODIFIED":
            path_modify_counts[event.path] += 1
        path_timestamps[event.path].append(event.timestamp)
        window_start = event.timestamp - timedelta(seconds=BURST_WINDOW_SECONDS)
        recent = [t for t in path_timestamps[event.path] if t >= window_start]
        path_burst_flags[event.path] = len(recent) >= BURST_THRESHOLD

    # Detect sequences
    sequence_findings = detect_sequences(sorted_events)

    # Score each event
    results = []
    for event in sorted_events:
        result = score_event(
            event, profile,
            path_modify_counts,
            path_burst_flags,
            sequence_findings,
        )
        results.append(result)

    return results, sequence_findings
