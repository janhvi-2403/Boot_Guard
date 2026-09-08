"""Versioned, auditable BootGuard incident construction and persistence."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from storage import INCIDENTS_FILE, atomic_json, read_json

INCIDENT_SCHEMA_VERSION = 1

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _decision(result: Any, correlation: dict[str, Any]) -> str:
    classification = str(getattr(result, "classification", "NORMAL")).upper()
    relation = str(correlation.get("classification", "UNVERIFIED")).upper()
    if relation == "EXPECTED":
        return "EXPECTED"
    if classification == "ANOMALOUS":
        return "ANOMALOUS"
    if relation in {"UNEXPECTED", "UNEXPLAINED"}:
        return "UNEXPLAINED" if classification == "NORMAL" else classification
    return classification if classification != "NORMAL" else "UNVERIFIED"

def incident_id_for(event_id: str) -> str:
    return "inc-" + hashlib.sha256(event_id.encode("utf-8")).hexdigest()[:16]

def build_incident(event: Any, result: Any, correlation: dict[str, Any],
                   capabilities: dict[str, Any], explanation: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build one self-contained incident.  Missing evidence stays explicit."""
    context = getattr(result, "context", {}) if isinstance(getattr(result, "context", {}), dict) else {}
    package = correlation.get("package_context", {}) if isinstance(correlation, dict) else {}
    journal = correlation.get("journal_context", {}) if isinstance(correlation, dict) else {}
    event_id = str(getattr(event, "event_id", ""))
    decision = _decision(result, correlation)
    severity = str(getattr(event, "risk", "UNKNOWN")).upper()
    return {
        "schema_version": INCIDENT_SCHEMA_VERSION,
        "incident_id": incident_id_for(event_id),
        "created_at": _now(), "updated_at": _now(),
        "investigation_status": "OPEN" if decision not in {"EXPECTED", "NORMAL"} else "OBSERVED",
        "event_ids": [event_id], "affected_paths": [getattr(event, "path", "")],
        "component": context.get("component", "UNKNOWN"),
        "event_type": getattr(event, "event_type", ""),
        "integrity": {"status": getattr(event, "integrity_status", ""),
                      "expected_sha256": getattr(event, "expected_sha256", None),
                      "observed_sha256": getattr(event, "actual_sha256", None),
                      "baseline_schema_version": 2},
        "correlation": {"classification": correlation.get("classification", "UNVERIFIED"),
                        "confidence": correlation.get("confidence", "LOW"),
                        "reason": correlation.get("reason", "Correlation evidence unavailable."),
                        "package": package, "journal": journal},
        "process_attribution": {"status": "UNAVAILABLE", "reason": "inotify does not identify the process responsible for a filesystem change."},
        "deterministic_evidence": {"risk": severity, "risk_score": getattr(event, "risk_score", 0),
                                   "rule_score": context.get("rule_score", getattr(result, "score", 0)),
                                   "rules": [getattr(rule, "rule_id", "") for rule in getattr(result, "rules_triggered", [])],
                                   "reasons": list(getattr(result, "reasons", []))},
        "ml_evidence": {"status": context.get("ml_status", "UNAVAILABLE"),
                        "anomaly_score": context.get("ml_anomaly_score"),
                        "detail": context.get("ml_detail", "No ML evidence available.")},
        "decision": decision, "severity": severity,
        "final_risk_score": getattr(result, "score", getattr(event, "risk_score", 0)),
        "explanation": explanation or {"summary": getattr(event, "reason", "No explanation available.")},
        "recommendation": _recommendation(decision, severity),
        "capabilities": capabilities,
    }

def _recommendation(decision: str, severity: str) -> str:
    if severity in {"CRITICAL", "HIGH"}:
        return "Preserve evidence, verify the baseline and package transaction, and investigate before rebooting; no automatic remediation was performed."
    if decision == "EXPECTED":
        return "Record the matching maintenance evidence and review the transaction if the change was not planned."
    return "Verify the affected artifact and look for an authorized package or maintenance transaction; unexplained does not mean malicious."

def save_incidents(incidents: list[dict[str, Any]], path: Path = INCIDENTS_FILE) -> Path:
    return atomic_json(path, {"schema_version": 1, "generated_at": _now(), "incidents": incidents})

def load_incidents(path: Path = INCIDENTS_FILE) -> dict[str, Any]:
    return read_json(path, {"schema_version": 1, "incidents": []})
