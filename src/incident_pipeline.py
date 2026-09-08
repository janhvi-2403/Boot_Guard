"""Batch worker that turns canonical raw events into current UI artifacts.

The monitor deliberately remains lightweight.  Run this worker after event
delivery (for example through the supplied systemd path unit) to perform
context collection, analysis, incident construction, and artifact refresh.
"""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from capabilities import collect_capabilities
from event_correlation import correlate_event
from event_loader import EVENT_LOG, load_events
from feature_engine import extract_features_with_context
from incident_engine import build_incident, save_incidents
from storage import CAPABILITIES_FILE, REPORT_FILE, TRUST_SCORE_FILE, atomic_json
from timeline_engine import build_timeline, save_timeline
from trust_score import calculate_trust_score

def refresh(log_path: Path = EVENT_LOG) -> dict[str, Any]:
    from anomaly_detector import analyze_events
    from explainability import explain_all
    from ml_anomaly_detector import combine_rule_and_ml
    from profile_engine import load_profile
    from report_generator import build_json_report, build_text_report
    from storage import REPORT_TEXT_FILE
    from system_context import collect_contexts

    events, malformed = load_events(log_path)
    try:
        profile = load_profile()
    except Exception:
        profile = None
    context = collect_contexts(events) if events else {"by_event_id": {}}
    results, sequences = analyze_events(events, profile, system_context=context)
    features = extract_features_with_context(events, system_context=context)
    combine_rule_and_ml(results, features, profile)
    by_id = {event.event_id: event for event in events}
    explanations = {item.event_id: item for item in explain_all(results, by_id, profile)}
    capabilities = collect_capabilities()
    atomic_json(CAPABILITIES_FILE, {"schema_version": 1, "generated_at": _now(), **capabilities})

    incidents = []
    feature_by_id = {feature.event_id: feature for feature in features}
    for result in results:
        event = by_id[result.event_id]
        event_context = context.get("by_event_id", {}).get(event.event_id, {})
        correlation = correlate_event(_event_dict(event), event_context)
        result.context["correlation_classification"] = correlation.get("classification", "UNVERIFIED")
        result.context["correlation_confidence"] = correlation.get("confidence", "LOW")
        if result.classification != "NORMAL" or correlation.get("classification") in {"UNEXPLAINED", "UNEXPECTED"}:
            finding = explanations.get(event.event_id)
            explanation = {"summary": getattr(finding, "what", event.reason),
                           "why": getattr(finding, "why_reasons", result.reasons)}
            incidents.append(build_incident(event, result, correlation, capabilities, explanation))
    save_incidents(incidents)
    timeline = build_timeline(events, results, incidents)
    save_timeline(timeline)
    baseline_healthy = _baseline_healthy()
    trust = calculate_trust_score(results, baseline_healthy, capabilities, incidents)
    atomic_json(TRUST_SCORE_FILE, {"schema_version": 1, "generated_at": _now(), **trust})

    findings = list(explanations.values())
    report = build_json_report(events, results, findings, sequences, profile)
    report["schema_version"] = 3
    report["incidents"] = {"count": len(incidents), "open_count": sum(i["investigation_status"] == "OPEN" for i in incidents)}
    report["analysis_summary"]["expected_count"] = sum(i["decision"] == "EXPECTED" for i in incidents)
    report["analysis_summary"]["unexplained_count"] = sum(i["decision"] == "UNEXPLAINED" for i in incidents)
    report["analysis_summary"]["critical_count"] = sum(i["severity"] == "CRITICAL" for i in incidents)
    report["pipeline"] = {"schema_version": 1, "raw_event_log": str(log_path), "malformed_records": malformed,
                          "incident_count": len(incidents), "generated_at": _now()}
    atomic_json(REPORT_FILE, report)
    REPORT_TEXT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_TEXT_FILE.write_text(build_text_report(report, findings, sequences), encoding="utf-8")
    return {"events": len(events), "incidents": len(incidents), "malformed": malformed}

def _event_dict(event: Any) -> dict[str, Any]:
    return {"path": event.path, "status": event.integrity_status, "events": event.events,
            "risk": {"level": event.risk, "score": event.risk_score}}

def _baseline_healthy() -> bool:
    try:
        from bootguard_monitor_new import load_baseline, verify_baseline_self_hash
        return verify_baseline_self_hash(load_baseline())
    except Exception:
        return False

def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()

def main() -> None:
    parser = argparse.ArgumentParser(description="Refresh canonical BootGuard incident artifacts.")
    parser.add_argument("--log", type=Path, default=EVENT_LOG)
    args = parser.parse_args()
    print(refresh(args.log))

if __name__ == "__main__":
    main()
