#!/usr/bin/env python3
"""
BootGuard Explainability Module
=================================
Generates structured, human-readable explanations for every
SUSPICIOUS or ANOMALOUS security finding.

Every finding must answer:
  WHAT    — What happened (event type, integrity status)
  WHERE   — Which /boot path was affected
  WHEN    — Timestamp and temporal context
  CHANGED — What changed (hash details if available)
  UNUSUAL — How unusual was it (evidence strength, rule breakdown)
  WHY     — Which rules fired and why
  EVIDENCE — Specific data supporting the classification
  RECOMMEND — Safe investigation steps (no automatic remediation)

Important:
  - Never recommends automatic remediation.
  - Never claims "malware detected" without actual evidence.
  - Uses "anomalous boot-integrity behavior" or "suspicious activity".
  - Recommendations are for human administrator action only.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from anomaly_detector import AnomalyResult, RuleContribution
from event_loader import SecurityEvent
from feature_engine import classify_component, is_protected

logger = logging.getLogger("bootguard.explainability")


# ---------------------------------------------------------------------------
# Structured explanation
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """
    A fully-explained security finding for a suspicious or anomalous event.
    """
    event_id: str
    classification: str      # SUSPICIOUS | ANOMALOUS
    evidence_strength: int   # 0–100 (NOT a probability)
    timestamp_iso: str

    # WHAT
    what: str

    # WHERE
    where: str
    component: str

    # WHEN
    when: str
    temporal_context: str    # e.g. "Hour 03:xx UTC (unusual — not in profile)"

    # WHAT CHANGED
    change_detail: str

    # HOW UNUSUAL
    unusual_detail: str

    # WHY classified
    why_reasons: list[str] = field(default_factory=list)

    # EVIDENCE
    evidence: list[str] = field(default_factory=list)

    # RECOMMENDATIONS
    recommendations: list[str] = field(default_factory=list)

    # Supporting rule details
    rule_contributions: list[dict] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Recommendation catalogue
# ---------------------------------------------------------------------------

def _recommendations_for(
    status: str,
    path: str,
    component: str,
    protected: bool,
) -> list[str]:
    """
    Generate safe investigation recommendations based on finding context.

    All recommendations are passive investigative steps.
    None modify /boot, kernel, or GRUB.
    """
    recs = []

    if status == "MODIFIED":
        recs.append(
            f"Compare current hash of '{path}' against your trusted baseline: "
            f"sha256sum {path}"
        )
        recs.append(
            "Review recent system package installations or updates that might "
            "legitimately modify this file (dpkg -l, apt history)."
        )
        if component in ("KERNEL", "INITRD"):
            recs.append(
                "Verify the kernel package was recently updated by the system "
                f"package manager: dpkg -l | grep linux-image"
            )
            recs.append(
                "If modification was unexpected, consider booting from a known-good "
                "kernel and investigating the modified image."
            )
        if component == "GRUB_CFG":
            recs.append(
                "Review /boot/grub/grub.cfg for unexpected entries. "
                "Legitimate changes come from update-grub."
            )
        recs.append(
            "Check system logs for recent privileged activity: "
            "journalctl -p warning --since '1 hour ago'"
        )

    elif status == "MISSING":
        recs.append(
            f"Verify whether '{path}' was intentionally removed (e.g., kernel removal "
            f"via dpkg --remove). Check: dpkg -l | grep linux"
        )
        recs.append(
            "If removal was unintentional, do NOT reboot until the file is restored "
            "from a known-good source."
        )
        if component in ("KERNEL", "INITRD"):
            recs.append(
                "A missing kernel or initrd is a critical boot risk. "
                "Verify you have at least one working kernel before rebooting."
            )

    elif status == "UNTRACKED":
        recs.append(
            f"Identify who or what created '{path}': "
            f"stat {path} ; ls -la {path}"
        )
        recs.append(
            "Check whether this file is a legitimate system file introduced by "
            "a recent package update."
        )
        recs.append(
            "If the file is unexpected, examine its contents and do not execute it."
        )

    elif status == "HASH_ERROR":
        recs.append(
            f"Investigate why '{path}' cannot be read: "
            f"ls -la {path} ; stat {path}"
        )
        recs.append(
            "Check for permission changes that might indicate tampering: "
            "getfattr -n security.selinux " + path
        )

    # General recommendations always included for high-severity
    if protected:
        recs.append(
            "Consider regenerating the BootGuard baseline if legitimate changes "
            "were made: sudo python3 boot_baseline_new.py"
        )

    recs.append(
        "Do NOT automatically restore, delete, or quarantine files. "
        "Investigate first, then consult your security policy."
    )

    return recs


# ---------------------------------------------------------------------------
# Explanation generation
# ---------------------------------------------------------------------------

def explain_finding(
    anomaly: AnomalyResult,
    event: Optional[SecurityEvent],
    profile: Optional[dict] = None,
) -> Finding:
    """
    Generate a fully structured explanation for an anomalous/suspicious finding.

    Args:
        anomaly: The anomaly result from the detector.
        event:   The corresponding SecurityEvent (for hash details, timestamps).
        profile: Behavioral profile for temporal context (optional).

    Returns:
        Finding dataclass with all explanation fields populated.
    """
    path = anomaly.path
    component = classify_component(path)
    protected = is_protected(path)

    # --- WHAT ---
    status = event.integrity_status if event else ""
    status_descriptions = {
        "MODIFIED":   "A protected boot file was modified (SHA-256 hash changed).",
        "MISSING":    "A protected boot file disappeared from the filesystem.",
        "UNTRACKED":  "An unrecognized file appeared in the /boot area.",
        "HASH_ERROR": "A protected boot file could not be read or hashed.",
        "OVERFLOW":   "inotify queue overflow — filesystem events were lost.",
    }
    what = status_descriptions.get(status, f"Boot-integrity event with status '{status}'.")

    # --- WHERE ---
    where = path
    if protected:
        where_detail = f"{path} (PROTECTED — high-criticality boot artifact)"
    else:
        where_detail = f"{path} (component: {component})"

    # --- WHEN ---
    ts_iso = anomaly.timestamp_iso
    try:
        ts_dt = datetime.fromisoformat(ts_iso)
        when_str = ts_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        hour = ts_dt.hour
    except (ValueError, TypeError):
        when_str = ts_iso
        hour = -1

    temporal_context = ""
    if profile and hour >= 0:
        profile_hours = profile.get("hour_distribution", {})
        if str(hour) not in profile_hours:
            temporal_context = (
                f"Hour {hour:02d}:xx UTC was NOT present in the behavioral profile. "
                "Activity at this hour is outside the established normal pattern."
            )
        else:
            expected_count = profile_hours.get(str(hour), 0)
            temporal_context = (
                f"Hour {hour:02d}:xx UTC appeared {expected_count}x in the behavioral profile."
            )
    elif not profile:
        temporal_context = "No behavioral profile available for temporal comparison."

    # --- WHAT CHANGED ---
    if event and event.integrity_status == "MODIFIED":
        exp = event.expected_sha256 or "unknown"
        act = event.actual_sha256 or "unknown"
        change_detail = (
            f"SHA-256 mismatch detected.\n"
            f"  Expected (baseline): {exp}\n"
            f"  Actual   (current) : {act}"
        )
    elif event and event.integrity_status == "MISSING":
        exp = event.expected_sha256 or "unknown"
        change_detail = (
            f"File no longer exists on filesystem.\n"
            f"  Expected hash (baseline): {exp}"
        )
    elif event and event.integrity_status == "HASH_ERROR":
        change_detail = "File exists but could not be read. Integrity unknown."
    elif event and event.integrity_status == "UNTRACKED":
        change_detail = "File not present in trusted baseline. No expected hash."
    else:
        change_detail = "No detailed change information available."

    # --- HOW UNUSUAL ---
    if anomaly.score >= 80:
        unusual_level = "Very high evidence strength"
    elif anomaly.score >= 55:
        unusual_level = "High evidence strength"
    elif anomaly.score >= 25:
        unusual_level = "Moderate evidence strength"
    else:
        unusual_level = "Low evidence strength"

    rule_summary = "; ".join(r.rule_name for r in anomaly.rules_triggered)
    unusual_detail = (
        f"{unusual_level} ({anomaly.score}/100). "
        f"Rules triggered: {rule_summary or 'none'}."
    )

    # --- WHY ---
    why_reasons = anomaly.reasons or ["No specific rules triggered."]

    # --- EVIDENCE ---
    evidence = []
    if event:
        evidence.append(f"Event ID      : {event.event_id or 'N/A'}")
        evidence.append(f"Timestamp     : {ts_iso}")
        evidence.append(f"Integrity     : {event.integrity_status}")
        evidence.append(f"inotify ops   : {', '.join(event.events) or 'N/A'}")
        evidence.append(f"Risk level    : {event.risk} (score: {event.risk_score})")
        evidence.append(f"Risk reason   : {event.reason}")
        if event.expected_sha256:
            evidence.append(f"Expected SHA  : {event.expected_sha256}")
        if event.actual_sha256:
            evidence.append(f"Actual SHA    : {event.actual_sha256}")

    for rule in anomaly.rules_triggered:
        evidence.append(
            f"Rule {rule.rule_id} [{rule.rule_name}, +{rule.contribution}]: {rule.detail}"
        )

    # --- RECOMMENDATIONS ---
    recommendations = _recommendations_for(status, path, component, protected)

    rule_contribution_dicts = [
        {
            "rule_id": r.rule_id,
            "rule_name": r.rule_name,
            "contribution": r.contribution,
            "detail": r.detail,
        }
        for r in anomaly.rules_triggered
    ]

    return Finding(
        event_id=anomaly.event_id,
        classification=anomaly.classification,
        evidence_strength=anomaly.score,
        timestamp_iso=ts_iso,
        what=what,
        where=where_detail,
        component=component,
        when=when_str,
        temporal_context=temporal_context,
        change_detail=change_detail,
        unusual_detail=unusual_detail,
        why_reasons=why_reasons,
        evidence=evidence,
        recommendations=recommendations,
        rule_contributions=rule_contribution_dicts,
    )


def explain_all(
    anomaly_results: list[AnomalyResult],
    events_by_id: dict[str, SecurityEvent],
    profile: Optional[dict] = None,
    min_classification: str = "SUSPICIOUS",
) -> list[Finding]:
    """
    Generate explanations for all findings above a severity threshold.

    Args:
        anomaly_results:  All results from the anomaly detector.
        events_by_id:     Dict mapping event_id → SecurityEvent.
        profile:          Behavioral profile (optional).
        min_classification: Include only SUSPICIOUS and ANOMALOUS (default),
                            or set to 'ANOMALOUS' for anomalies only.

    Returns:
        List of Finding objects, sorted by evidence_strength descending.
    """
    include = {"SUSPICIOUS", "ANOMALOUS"}
    if min_classification == "ANOMALOUS":
        include = {"ANOMALOUS"}

    findings = []
    for ar in anomaly_results:
        if ar.classification not in include:
            continue
        event = events_by_id.get(ar.event_id)
        finding = explain_finding(ar, event, profile)
        findings.append(finding)

    # Sort highest evidence strength first
    findings.sort(key=lambda f: f.evidence_strength, reverse=True)
    return findings
