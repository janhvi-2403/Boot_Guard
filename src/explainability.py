#!/usr/bin/env python3
"""
BootGuard Explainability Module
================================

Converts anomaly-detector results into structured, human-readable
security findings.

Phase 2 responsibilities:
    1. Explain WHY an event was classified.
    2. Explain WHAT happened.
    3. Explain WHERE it happened.
    4. Explain WHEN it happened.
    5. Explain WHAT changed.
    6. Show evidence supporting the decision.
    7. Explain behavioral-profile deviations.
    8. Explain detected event sequences.
    9. Provide safe investigation recommendations.

Important security principles:
    - No automatic remediation.
    - No claim of "malware detected" without direct evidence.
    - Scores represent evidence strength, NOT probability.
    - Every anomaly must have traceable rule evidence.
    - Recommendations are investigative only.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from anomaly_detector import (
    AnomalyResult,
    RuleContribution,
)
from event_loader import SecurityEvent
from feature_engine import (
    classify_component,
    is_protected,
)

logger = logging.getLogger("bootguard.explainability")


# ---------------------------------------------------------------------------
# Structured finding
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """
    Fully explained BootGuard security finding.

    This structure is intentionally JSON-serialisable through dataclasses.asdict().
    """

    # Identity
    event_id: str
    classification: str
    evidence_strength: int
    timestamp_iso: str

    # Event context
    event_type: str
    integrity_status: str
    risk: str
    risk_score: int

    # WHAT
    what: str

    # WHERE
    where: str
    component: str
    protected: bool

    # WHEN
    when: str
    temporal_context: str

    # WHAT CHANGED
    change_detail: str

    # HOW UNUSUAL
    unusual_detail: str

    # WHY
    why_reasons: list[str] = field(default_factory=list)

    # EVIDENCE
    evidence: list[str] = field(default_factory=list)

    # Recommendations
    recommendations: list[str] = field(default_factory=list)

    # Individual rule details
    rule_contributions: list[dict] = field(default_factory=list)

    # Sequence information
    sequence_findings: list[dict] = field(default_factory=list)

    # Phase 3 evidence is copied from the corresponding analysis result.
    ml_status: str = "UNAVAILABLE"
    ml_anomaly_score: Optional[int] = None
    rule_score: Optional[int] = None


# ---------------------------------------------------------------------------
# Status descriptions
# ---------------------------------------------------------------------------

STATUS_DESCRIPTIONS = {
    "MODIFIED": (
        "A previously tracked boot artifact has a SHA-256 hash that "
        "differs from the trusted baseline."
    ),
    "MISSING": (
        "A boot artifact present in the trusted baseline is no longer "
        "present on the filesystem."
    ),
    "UNCHANGED": (
        "The boot artifact matches its trusted baseline."
    ),
    "UNTRACKED": (
        "An observed file is not present in the trusted BootGuard baseline."
    ),
    "HASH_ERROR": (
        "BootGuard could not calculate or verify the file hash."
    ),
    "OVERFLOW": (
        "The inotify event queue overflowed. Some filesystem events "
        "may have been lost and the monitoring window contains an "
        "integrity-verification gap."
    ),
}


# ---------------------------------------------------------------------------
# Safe investigation recommendations
# ---------------------------------------------------------------------------

def _recommendations_for(
    status: str,
    path: str,
    component: str,
    protected: bool,
) -> list[str]:
    """
    Generate passive investigation recommendations.

    Nothing returned by this function modifies, deletes, restores,
    executes, or quarantines a file.
    """

    recommendations: list[str] = []

    # ------------------------------------------------------------------
    # MODIFIED
    # ------------------------------------------------------------------

    if status == "MODIFIED":
        recommendations.append(
            f"Compare the current SHA-256 hash of '{path}' with the "
            "trusted BootGuard baseline."
        )

        recommendations.append(
            f"Run: sha256sum '{path}'"
        )

        recommendations.append(
            "Review recent package installations and upgrades to determine "
            "whether the modification was legitimate."
        )

        recommendations.append(
            "Review recent privileged activity in system logs."
        )

        if component in ("KERNEL", "INITRD"):
            recommendations.append(
                "Check installed Linux kernel packages with: "
                "dpkg -l | grep linux-image"
            )

            recommendations.append(
                "Review package-manager history for a legitimate kernel "
                "or initramfs update."
            )

        elif component == "GRUB_CFG":
            recommendations.append(
                "Review /boot/grub/grub.cfg for unexpected boot entries "
                "or configuration changes."
            )

            recommendations.append(
                "Determine whether update-grub or a package update "
                "legitimately regenerated grub.cfg."
            )

    # ------------------------------------------------------------------
    # MISSING
    # ------------------------------------------------------------------

    elif status == "MISSING":
        recommendations.append(
            f"Verify whether '{path}' was intentionally removed."
        )

        recommendations.append(
            "Review installed and recently removed packages using dpkg."
        )

        if component in ("KERNEL", "INITRD"):
            recommendations.append(
                "Verify that at least one known-good kernel and matching "
                "initramfs remain available before rebooting."
            )

        if protected:
            recommendations.append(
                "Treat disappearance of a protected boot artifact as a "
                "boot-integrity concern until its cause is established."
            )

    # ------------------------------------------------------------------
    # UNTRACKED
    # ------------------------------------------------------------------

    elif status == "UNTRACKED":
        recommendations.append(
            f"Inspect the metadata of '{path}' using stat and ls."
        )

        recommendations.append(
            f"Run: stat '{path}'"
        )

        recommendations.append(
            "Determine whether the file was created by a legitimate "
            "package installation or system operation."
        )

        recommendations.append(
            "If the file is unexpected, inspect it without executing it."
        )

    # ------------------------------------------------------------------
    # HASH ERROR
    # ------------------------------------------------------------------

    elif status == "HASH_ERROR":
        recommendations.append(
            f"Investigate why '{path}' could not be read or hashed."
        )

        recommendations.append(
            f"Run: ls -la '{path}'"
        )

        recommendations.append(
            f"Run: stat '{path}'"
        )

        recommendations.append(
            "Review filesystem permissions and recent privileged activity."
        )

    # ------------------------------------------------------------------
    # OVERFLOW
    # ------------------------------------------------------------------

    elif status == "OVERFLOW":
        recommendations.append(
            "Treat the affected monitoring interval as incomplete because "
            "some inotify events may have been lost."
        )

        recommendations.append(
            "Run a full BootGuard integrity scan after the overflow."
        )

        recommendations.append(
            "Review system activity around the overflow timestamp."
        )

    # ------------------------------------------------------------------
    # Protected-file recommendation
    # ------------------------------------------------------------------

    if protected:
        recommendations.append(
            "Compare the observed state against the trusted BootGuard "
            "baseline before deciding whether the change is legitimate."
        )

    # ------------------------------------------------------------------
    # Universal safety rule
    # ------------------------------------------------------------------

    recommendations.append(
        "Do not automatically restore, delete, execute, or quarantine "
        "the affected file. Investigate first and follow the system "
        "administrator's security policy."
    )

    return recommendations


# ---------------------------------------------------------------------------
# Temporal explanation
# ---------------------------------------------------------------------------

def _build_temporal_context(
    timestamp_iso: str,
    profile: Optional[dict],
) -> tuple[str, str]:
    """
    Return:
        (formatted timestamp, temporal explanation)
    """

    try:
        timestamp = datetime.fromisoformat(timestamp_iso)
    except (ValueError, TypeError):
        return timestamp_iso, "Timestamp could not be parsed."

    # Convert only for presentation.
    when_str = timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    hour = timestamp.hour

    if not profile:
        return (
            when_str,
            "No behavioral profile is available for temporal comparison.",
        )

    profile_hours = profile.get("hour_distribution", {})

    if not profile_hours:
        return (
            when_str,
            "Behavioral profile contains no historical hour distribution.",
        )

    hour_key = str(hour)

    if hour_key not in profile_hours:
        return (
            when_str,
            (
                f"Activity occurred at {hour:02d}:xx UTC. "
                "This hour was not observed during the selected normal "
                "behavioral profile period."
            ),
        )

    count = profile_hours.get(hour_key, 0)

    return (
        when_str,
        (
            f"Activity occurred at {hour:02d}:xx UTC. "
            f"This hour appeared {count} time(s) in the behavioral profile."
        ),
    )


# ---------------------------------------------------------------------------
# Profile comparison
# ---------------------------------------------------------------------------

def _profile_evidence(
    event: SecurityEvent,
    profile: Optional[dict],
) -> list[str]:
    """
    Generate explicit evidence showing how the event compares with
    the behavioral profile.
    """

    evidence: list[str] = []

    if not profile:
        evidence.append(
            "No behavioral profile was available; profile-dependent "
            "rules were not used."
        )
        return evidence

    path = event.path
    component = classify_component(path)

    # Path frequency
    path_counts = profile.get("path_event_counts", {})
    path_count = path_counts.get(path, 0)

    evidence.append(
        f"Profile path frequency: '{path}' appeared {path_count} time(s)."
    )

    # Component frequency
    component_counts = profile.get("component_distribution", {})
    component_count = component_counts.get(component, 0)

    evidence.append(
        f"Profile component frequency: '{component}' appeared "
        f"{component_count} time(s)."
    )

    # Modification baseline
    modification_rate = profile.get("modification_rate")

    if modification_rate is not None:
        evidence.append(
            f"Profile modification rate: {float(modification_rate):.2%}."
        )

    # Protected-file baseline
    protected_rate = profile.get("protected_file_rate")

    if protected_rate is not None:
        evidence.append(
            f"Profile protected-file activity rate: "
            f"{float(protected_rate):.2%}."
        )

    # Rare path
    rare_paths = profile.get("rare_paths", [])

    if path in rare_paths:
        evidence.append(
            "This path is explicitly classified as rare in the "
            "behavioral profile."
        )

    # Rare component
    rare_components = profile.get("rare_components", [])

    if component in rare_components:
        evidence.append(
            f"Component '{component}' is explicitly classified as rare "
            "in the behavioral profile."
        )

    return evidence


# ---------------------------------------------------------------------------
# Change explanation
# ---------------------------------------------------------------------------

def _build_change_detail(
    event: Optional[SecurityEvent],
) -> str:
    """Generate precise integrity-change information."""

    if event is None:
        return "The original SecurityEvent was not available."

    status = event.integrity_status

    if status == "MODIFIED":
        expected = event.expected_sha256 or "unknown"
        actual = event.actual_sha256 or "unknown"

        return (
            "SHA-256 mismatch detected.\n"
            f"  Expected (trusted baseline): {expected}\n"
            f"  Actual   (observed)        : {actual}"
        )

    if status == "MISSING":
        expected = event.expected_sha256 or "unknown"

        return (
            "The file is no longer present on the filesystem.\n"
            f"  Expected baseline hash: {expected}"
        )

    if status == "UNTRACKED":
        return (
            "The observed path is not present in the trusted BootGuard "
            "baseline."
        )

    if status == "HASH_ERROR":
        return (
            "The file could not be read or hashed. Its integrity could "
            "not be established."
        )

    if status == "UNCHANGED":
        return (
            "The observed file matched the trusted baseline."
        )

    if status == "OVERFLOW":
        return (
            "The inotify event queue overflowed. Some filesystem events "
            "may not have been captured."
        )

    return f"No detailed change information is available for status '{status}'."


# ---------------------------------------------------------------------------
# Explain one anomaly
# ---------------------------------------------------------------------------

def explain_finding(
    anomaly: AnomalyResult,
    event: Optional[SecurityEvent],
    profile: Optional[dict] = None,
    sequence_findings: Optional[list[dict]] = None,
) -> Finding:
    """
    Generate a complete explanation for one anomaly result.
    """

    path = anomaly.path

    # ------------------------------------------------------------------
    # Basic context
    # ------------------------------------------------------------------

    component = classify_component(path)
    protected = is_protected(path)

    status = event.integrity_status if event else "UNKNOWN"
    event_type = event.event_type if event else "UNKNOWN"
    risk = event.risk if event else "UNKNOWN"
    risk_score = event.risk_score if event else 0

    # ------------------------------------------------------------------
    # WHAT
    # ------------------------------------------------------------------

    what = STATUS_DESCRIPTIONS.get(
        status,
        f"Boot-integrity event with status '{status}'.",
    )

    # ------------------------------------------------------------------
    # WHERE
    # ------------------------------------------------------------------

    if protected:
        where = (
            f"{path} "
            f"(PROTECTED boot artifact; component={component})"
        )
    else:
        where = (
            f"{path} "
            f"(component={component})"
        )

    # ------------------------------------------------------------------
    # WHEN
    # ------------------------------------------------------------------

    when_str, temporal_context = _build_temporal_context(
        anomaly.timestamp_iso,
        profile,
    )

    # ------------------------------------------------------------------
    # WHAT CHANGED
    # ------------------------------------------------------------------

    change_detail = _build_change_detail(event)

    # ------------------------------------------------------------------
    # HOW UNUSUAL
    # ------------------------------------------------------------------

    if anomaly.score >= 80:
        unusual_level = "Very high evidence strength"
    elif anomaly.score >= 55:
        unusual_level = "High evidence strength"
    elif anomaly.score >= 25:
        unusual_level = "Moderate evidence strength"
    else:
        unusual_level = "Low evidence strength"

    rule_names = [
        rule.rule_name
        for rule in anomaly.rules_triggered
    ]

    unusual_detail = (
        f"{unusual_level}: {anomaly.score}/100. "
        f"Evidence is based on {len(anomaly.rules_triggered)} "
        f"triggered rule(s). "
        f"Rules: {', '.join(rule_names) if rule_names else 'none'}."
    )

    # ------------------------------------------------------------------
    # WHY
    # ------------------------------------------------------------------

    why_reasons = list(anomaly.reasons)

    if not why_reasons:
        why_reasons = [
            "No individual anomaly rule produced a contribution."
        ]

    # ------------------------------------------------------------------
    # EVIDENCE
    # ------------------------------------------------------------------

    evidence: list[str] = []

    if event:
        evidence.append(
            f"Event ID: {event.event_id or 'N/A'}"
        )

        evidence.append(
            f"Event type: {event.event_type}"
        )

        evidence.append(
            f"Integrity status: {event.integrity_status}"
        )

        evidence.append(
            f"Path: {event.path}"
        )

        evidence.append(
            f"Component: {component}"
        )

        evidence.append(
            f"Protected file: {'YES' if protected else 'NO'}"
        )

        evidence.append(
            f"inotify operations: "
            f"{', '.join(event.events) if event.events else 'N/A'}"
        )

        evidence.append(
            f"Risk: {event.risk} "
            f"(risk score={event.risk_score})"
        )

        if event.reason:
            evidence.append(
                f"Risk reason: {event.reason}"
            )

        if event.expected_sha256:
            evidence.append(
                f"Expected SHA-256: {event.expected_sha256}"
            )

        if event.actual_sha256:
            evidence.append(
                f"Actual SHA-256: {event.actual_sha256}"
            )

    # Add profile evidence
    evidence.extend(
        _profile_evidence(event, profile)
        if event
        else []
    )

    # Add rule evidence
    for rule in anomaly.rules_triggered:
        evidence.append(
            f"Rule {rule.rule_id} "
            f"[{rule.rule_name}, +{rule.contribution}]: "
            f"{rule.detail}"
        )

    # ------------------------------------------------------------------
    # Sequence evidence
    # ------------------------------------------------------------------

    matching_sequences: list[dict] = []

    if sequence_findings:
        for finding in sequence_findings:
            finding_path = finding.get("path")

            paths = finding.get("paths", [])

            if (
                finding_path == path
                or path in paths
            ):
                matching_sequences.append(finding)

                evidence.append(
                    f"Sequence finding: "
                    f"{finding.get('description', finding.get('type', 'unknown'))}"
                )

                why_reasons.append(
                    finding.get(
                        "description",
                        f"Sequence detected: {finding.get('type', 'unknown')}",
                    )
                )

    # ------------------------------------------------------------------
    # Recommendations
    # ------------------------------------------------------------------

    recommendations = _recommendations_for(
        status=status,
        path=path,
        component=component,
        protected=protected,
    )

    # ------------------------------------------------------------------
    # Rule dictionaries
    # ------------------------------------------------------------------

    rule_contribution_dicts = [
        {
            "rule_id": rule.rule_id,
            "rule_name": rule.rule_name,
            "contribution": rule.contribution,
            "detail": rule.detail,
        }
        for rule in anomaly.rules_triggered
    ]

    # ------------------------------------------------------------------
    # Construct Finding
    # ------------------------------------------------------------------

    return Finding(
        event_id=anomaly.event_id,
        classification=anomaly.classification,
        evidence_strength=anomaly.score,
        timestamp_iso=anomaly.timestamp_iso,

        event_type=event_type,
        integrity_status=status,
        risk=risk,
        risk_score=risk_score,

        what=what,

        where=where,
        component=component,
        protected=protected,

        when=when_str,
        temporal_context=temporal_context,

        change_detail=change_detail,

        unusual_detail=unusual_detail,

        why_reasons=why_reasons,

        evidence=evidence,

        recommendations=recommendations,

        rule_contributions=rule_contribution_dicts,

        sequence_findings=matching_sequences,

        ml_status=str(anomaly.context.get("ml_status", "UNAVAILABLE")),
        ml_anomaly_score=anomaly.context.get("ml_anomaly_score"),
        rule_score=anomaly.context.get("rule_score", anomaly.score),
    )


# ---------------------------------------------------------------------------
# Explain all anomalous/suspicious events
# ---------------------------------------------------------------------------

def explain_all(
    anomaly_results: list[AnomalyResult],
    events_by_id: dict[str, SecurityEvent],
    profile: Optional[dict] = None,
    sequence_findings: Optional[list[dict]] = None,
    min_classification: str = "SUSPICIOUS",
) -> list[Finding]:
    """
    Generate explanations for anomaly results.

    Args:
        anomaly_results:
            Results produced by anomaly_detector.analyze_events().

        events_by_id:
            Mapping from event ID to SecurityEvent.

        profile:
            Behavioral profile.

        sequence_findings:
            Findings produced by anomaly_detector.detect_sequences().

        min_classification:
            "SUSPICIOUS" -> include SUSPICIOUS + ANOMALOUS.
            "ANOMALOUS"  -> include ANOMALOUS only.

    Returns:
        Findings sorted by evidence strength descending.
    """

    if min_classification == "ANOMALOUS":
        included = {"ANOMALOUS"}
    else:
        included = {
            "SUSPICIOUS",
            "ANOMALOUS",
        }

    findings: list[Finding] = []

    for anomaly in anomaly_results:

        if anomaly.classification not in included:
            continue

        event = events_by_id.get(anomaly.event_id)

        finding = explain_finding(
            anomaly=anomaly,
            event=event,
            profile=profile,
            sequence_findings=sequence_findings,
        )

        findings.append(finding)

    # Highest evidence first
    findings.sort(
        key=lambda finding: finding.evidence_strength,
        reverse=True,
    )

    return findings


# ---------------------------------------------------------------------------
# Sequence-only explanations
# ---------------------------------------------------------------------------

def explain_sequences(
    sequence_findings: list[dict],
) -> list[dict]:
    """
    Convert detector sequence findings into report-friendly structures.

    This allows sequence detections to appear in reports even when
    there is no single event that should be considered the trigger.
    """

    explanations: list[dict] = []

    for finding in sequence_findings:

        finding_type = finding.get("type", "UNKNOWN")

        score = finding.get(
            "score_contribution",
            0,
        )

        description = finding.get(
            "description",
            "Suspicious event sequence detected.",
        )

        explanations.append(
            {
                "type": finding_type,
                "description": description,
                "evidence_strength": score,
                "path": finding.get("path"),
                "paths": finding.get("paths", []),
                "investigation_required": True,
                "automatic_remediation": False,
            }
        )

    return explanations
