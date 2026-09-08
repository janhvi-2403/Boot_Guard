#!/usr/bin/env python3
"""
BootGuard Report Generator
============================
Generates structured security reports from Phase 2 analysis results.

Output files:
  /var/lib/bootguard/security_report.json  — machine-readable
  /var/lib/bootguard/security_report.txt   — human-readable

Report sections:
  1. Analysis summary (period, event counts, risk distribution)
  2. Behavioral profile metadata
  3. Sequence findings (suspicious event patterns)
  4. Per-finding details (WHAT/WHERE/WHEN/CHANGED/WHY/EVIDENCE/RECOMMEND)
  5. Affected components
  6. Limitations and caveats

Security assumptions documented in report:
  - SHA-256 only; no hardware-rooted trust
  - TOCTOU limitations
  - inotify queue overflow gaps
  - No automatic remediation
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from anomaly_detector import AnomalyResult
from event_loader import SecurityEvent
from explainability import Finding
from storage import REPORT_FILE, REPORT_TEXT_FILE, REPORTS_DIR

logger = logging.getLogger("bootguard.report_generator")

REPORT_DIR = REPORTS_DIR
REPORT_JSON = REPORT_FILE
REPORT_TXT = REPORT_TEXT_FILE

REPORT_SCHEMA_VERSION = 2


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

def _finding_to_dict(f: Finding) -> dict:
    """Serialise a Finding to a plain dict."""
    return {
        "event_id": f.event_id,
        "classification": f.classification,
        "evidence_strength": f.evidence_strength,
        "timestamp": f.timestamp_iso,
        "what": f.what,
        "where": f.where,
        "component": f.component,
        "when": f.when,
        "temporal_context": f.temporal_context,
        "change_detail": f.change_detail,
        "unusual_detail": f.unusual_detail,
        "why_reasons": f.why_reasons,
        "evidence": f.evidence,
        "recommendations": f.recommendations,
        "rule_contributions": f.rule_contributions,
        "ml_status": f.ml_status,
        "ml_anomaly_score": f.ml_anomaly_score,
        "rule_score": f.rule_score,
        "final_score": f.evidence_strength,
    }


def build_json_report(
    events: list[SecurityEvent],
    anomaly_results: list[AnomalyResult],
    findings: list[Finding],
    sequence_findings: list[dict],
    profile: Optional[dict],
) -> dict:
    """
    Build the machine-readable JSON report structure.
    """
    now = datetime.now(timezone.utc).isoformat()

    total = len(events)
    normal_count = sum(1 for r in anomaly_results if r.classification == "NORMAL")
    suspicious_count = sum(1 for r in anomaly_results if r.classification == "SUSPICIOUS")
    anomalous_count = sum(1 for r in anomaly_results if r.classification == "ANOMALOUS")

    # Aggregate only evidence already collected for the analyzed events.  This
    # avoids inventing a current-time package/journal summary for old records.
    context_summary = {
        "events_with_package_activity": 0,
        "events_with_dpkg_activity": 0,
        "events_with_apt_activity": 0,
        "events_with_journal_activity": 0,
    }
    for result in anomaly_results:
        context = result.context if isinstance(result.context, dict) else {}
        if context.get("package_activity_context"):
            context_summary["events_with_package_activity"] += 1
        if context.get("dpkg_activity"):
            context_summary["events_with_dpkg_activity"] += 1
        if context.get("apt_activity"):
            context_summary["events_with_apt_activity"] += 1
        if any(context.get(key) for key in (
            "journal_package_activity", "journal_boot_activity", "journal_kernel_activity"
        )):
            context_summary["events_with_journal_activity"] += 1

    # Risk distribution from raw events
    risk_dist: dict[str, int] = {}
    for ev in events:
        risk_dist[ev.risk] = risk_dist.get(ev.risk, 0) + 1

    # Status distribution
    status_dist: dict[str, int] = {}
    for ev in events:
        status_dist[ev.integrity_status] = status_dist.get(ev.integrity_status, 0) + 1

    # Affected components
    component_counts: dict[str, int] = {}
    from feature_engine import classify_component
    for ev in events:
        c = classify_component(ev.path)
        component_counts[c] = component_counts.get(c, 0) + 1

    # Analysis period
    timestamps = [ev.timestamp for ev in events if ev.timestamp]
    earliest = min(timestamps).isoformat() if timestamps else None
    latest = max(timestamps).isoformat() if timestamps else None

    ml_available = any(r.context.get("ml_status") == "AVAILABLE" for r in anomaly_results)
    report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "phase": "Phase 3",
        "generated_at": now,
        "report_type": "BootGuard Phase 3 Security Report",
        "analysis_summary": {
            "analysis_period": {"start": earliest, "end": latest},
            "events_analyzed": total,
            "normal_count": normal_count,
            "suspicious_count": suspicious_count,
            "anomalous_count": anomalous_count,
            "risk_distribution": risk_dist,
            "status_distribution": status_dist,
            "affected_components": component_counts,
        },
        "profile_metadata": {
            "profile_available": profile is not None,
            "profile_version": profile.get("profile_version") if profile else None,
            "profile_created_at": profile.get("created_at") if profile else None,
            "profile_source_events": profile.get("source_event_count") if profile else None,
            "profile_period": profile.get("analysis_period") if profile else None,
        },
        "context_summary": context_summary,
        "ml_summary": {
            "ml_available": ml_available,
            "model_type": "IsolationForest",
            "model_status": "AVAILABLE" if ml_available else "UNAVAILABLE",
            "feature_schema_version": 1,
        },
        "sequence_findings": sequence_findings,
        "findings": [_finding_to_dict(f) for f in findings],
        "finding_count": len(findings),
        "limitations": [
            "SHA-256 integrity monitoring only. No hardware-rooted trust (no TPM on this system).",
            "TOCTOU: files may change between inotify event and hash computation.",
            "inotify queue overflow would create monitoring gaps; IN_Q_OVERFLOW triggers re-scan.",
            "inotify does not report which process triggered the event.",
            "This system is a KVM VM with no UEFI, Secure Boot, or TPM.",
            "Evidence strength scores are NOT probabilities. They indicate rule-based severity.",
            "No automatic remediation is performed. All findings require human review.",
            "Classification 'ANOMALOUS' means unusual behavior, NOT confirmed malware or attack.",
        ],
    }

    return report


# ---------------------------------------------------------------------------
# Text report
# ---------------------------------------------------------------------------

def build_text_report(
    json_report: dict,
    findings: list[Finding],
    sequence_findings: list[dict],
) -> str:
    """
    Build the human-readable text report from the JSON report structure.
    """
    lines = []
    sep = "=" * 70
    thin = "-" * 70

    lines.append(sep)
    lines.append("  BOOTGUARD SECURITY INTELLIGENCE REPORT")
    lines.append("  Phase 2 — Behavioral Anomaly Detection")
    lines.append(sep)
    lines.append(f"  Generated : {json_report['generated_at']}")
    lines.append("")

    summary = json_report["analysis_summary"]
    period = summary["analysis_period"]

    lines.append("  ANALYSIS SUMMARY")
    lines.append(thin)
    lines.append(f"  Analysis period   : {period.get('start')} → {period.get('end')}")
    lines.append(f"  Events analyzed   : {summary['events_analyzed']}")
    lines.append(f"  Normal            : {summary['normal_count']}")
    lines.append(f"  Suspicious        : {summary['suspicious_count']}")
    lines.append(f"  Anomalous         : {summary['anomalous_count']}")
    lines.append("")
    lines.append("  AI/ML ANOMALY ANALYSIS")
    lines.append(thin)
    ml = json_report.get("ml_summary", {})
    lines.append(f"  Model             : {ml.get('model_type')}")
    lines.append(f"  Model status      : {ml.get('model_status')}")
    lines.append(f"  Feature schema    : v{ml.get('feature_schema_version')}")
    lines.append("")
    lines.append("  Risk Distribution:")
    for k, v in sorted(summary["risk_distribution"].items()):
        lines.append(f"    {k:12} : {v}")
    lines.append("")
    lines.append("  Integrity Status:")
    for k, v in sorted(summary["status_distribution"].items()):
        lines.append(f"    {k:12} : {v}")
    lines.append("")
    lines.append("  Affected Components:")
    for k, v in sorted(summary["affected_components"].items()):
        lines.append(f"    {k:20} : {v}")

    lines.append("")
    lines.append("  BEHAVIORAL PROFILE")
    lines.append(thin)
    pm = json_report["profile_metadata"]
    if pm["profile_available"]:
        lines.append(f"  Profile version   : {pm['profile_version']}")
        lines.append(f"  Profile created   : {pm['profile_created_at']}")
        lines.append(f"  Profile events    : {pm['profile_source_events']}")
        pp = pm.get("profile_period") or {}
        lines.append(f"  Profile period    : {pp.get('start')} → {pp.get('end')}")
    else:
        lines.append(
            "  No behavioral profile available. "
            "Profile-dependent rules (R4,R5,R8,R9) were not applied."
        )

    lines.append("")
    lines.append("  CONTEXT EVIDENCE")
    lines.append(thin)
    for label, value in json_report["context_summary"].items():
        lines.append(f"  {label.replace('_', ' ').title():35} : {value}")

    if sequence_findings:
        lines.append("")
        lines.append("  SUSPICIOUS EVENT SEQUENCES")
        lines.append(thin)
        for i, sf in enumerate(sequence_findings, 1):
            lines.append(f"  Sequence {i}: {sf.get('type', 'UNKNOWN')}")
            lines.append(f"    {sf.get('description', '')}")
            paths = sf.get("paths") or ([sf.get("path")] if sf.get("path") else [])
            for p in paths:
                lines.append(f"    Path: {p}")
    else:
        lines.append("")
        lines.append("  SUSPICIOUS EVENT SEQUENCES")
        lines.append(thin)
        lines.append("  No suspicious event sequences detected.")

    lines.append("")
    lines.append(f"  FINDINGS ({len(findings)} total)")
    lines.append(thin)

    if not findings:
        lines.append("  No suspicious or anomalous findings in this analysis window.")
    else:
        for i, f in enumerate(findings, 1):
            lines.append("")
            lines.append(f"  ─── Finding #{i} [{f.classification}] ───────────────────────────")
            lines.append(f"  Evidence Strength : {f.evidence_strength}/100")
            lines.append(f"  WHAT   : {f.what}")
            lines.append(f"  WHERE  : {f.where}")
            lines.append(f"  WHEN   : {f.when}")
            if f.temporal_context:
                lines.append(f"         : {f.temporal_context}")
            lines.append(f"  CHANGE : {f.change_detail}")
            lines.append(f"  UNUSUAL: {f.unusual_detail}")
            lines.append("")
            lines.append("  WHY (rules triggered):")
            for reason in f.why_reasons:
                lines.append(f"    • {reason}")
            lines.append("")
            lines.append("  EVIDENCE:")
            for ev_item in f.evidence:
                lines.append(f"    • {ev_item}")
            lines.append("")
            lines.append("  RECOMMENDATIONS (investigate, do not automatically remediate):")
            for rec in f.recommendations:
                lines.append(f"    → {rec}")

    lines.append("")
    lines.append("  SECURITY LIMITATIONS")
    lines.append(thin)
    for limitation in json_report["limitations"]:
        lines.append(f"  • {limitation}")

    lines.append("")
    lines.append(sep)
    lines.append("  END OF REPORT")
    lines.append(sep)

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Write helpers
# ---------------------------------------------------------------------------

def _write_atomic(path: Path, content: str) -> None:
    """Write content to path atomically via temp file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o644)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def generate_reports(
    events: list[SecurityEvent],
    anomaly_results: list[AnomalyResult],
    findings: list[Finding],
    sequence_findings: list[dict],
    profile: Optional[dict],
    json_path: Path = REPORT_JSON,
    txt_path: Path = REPORT_TXT,
) -> tuple[Path, Path]:
    """
    Generate and write both JSON and text security reports.

    Returns:
        (json_path, txt_path) of the written files.
    """
    json_report = build_json_report(
        events, anomaly_results, findings, sequence_findings, profile
    )
    text_report = build_text_report(json_report, findings, sequence_findings)

    _write_atomic(json_path, json.dumps(json_report, indent=2, default=str))
    _write_atomic(txt_path, text_report)

    logger.info("JSON report written to: %s", json_path)
    logger.info("Text report written to: %s", txt_path)

    return json_path, txt_path
