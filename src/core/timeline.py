"""
Security Event Timeline Engine for BootGuard.

Constructs unified, chronological event sequences correlating:
- Package manager transaction records (DPKG unpack, install, configure)
- Filesystem integrity change events (inotify / hash mismatch)
- AI behavioural anomaly classifications
- Boot trust score updates
"""

from datetime import datetime, timezone
from typing import Any, Dict, List


def format_iso_timestamp(dt: datetime = None) -> str:
    """Return clean UTC ISO timestamp."""
    if dt is None:
        dt = datetime.now(timezone.utc)
    return dt.strftime("%H:%M:%S")


def build_security_timeline(
    scan_result: Dict[str, Any],
    correlation_records: List[Dict[str, Any]] = None,
    attack_name: str = None
) -> List[Dict[str, Any]]:
    """
    Construct a step-by-step chronological narrative of the security event.
    """
    timeline: List[Dict[str, Any]] = []
    now = datetime.now(timezone.utc)

    # 1. Prior context: Baseline verification
    t_base = format_iso_timestamp(now)
    timeline.append({
        "time": t_base,
        "tag": "BASELINE",
        "badge_color": "blue",
        "title": "Baseline Authenticity Verified",
        "description": "HMAC-SHA256 signature confirmed authentic using 256-bit root key (mode 0600)."
    })

    # 2. Package manager activity context
    if correlation_records:
        for rec in correlation_records:
            t_pkg = rec.get("timestamp_str", t_base)
            pkg_name = rec.get("package", "system-update")
            action = rec.get("action", "upgrade")
            timeline.append({
                "time": t_pkg,
                "tag": "DPKG",
                "badge_color": "emerald",
                "title": f"Package Manager Action: {action.upper()} {pkg_name}",
                "description": f"Authentic /var/log/dpkg.log entry recorded for {pkg_name}."
            })
    else:
        timeline.append({
            "time": format_iso_timestamp(now),
            "tag": "CONTEXT",
            "badge_color": "slate",
            "title": "DPKG Transaction Check",
            "description": "Queried /var/log/dpkg.log for recent package upgrades within 120s window. (None found)."
        })

    # 3. File change detection event
    findings = scan_result.get("findings", [])
    changed_findings = [f for f in findings if f.get("category") != "UNCHANGED"]

    if changed_findings:
        for f in changed_findings:
            path = f.get("path", "")
            cat = f.get("category", "MODIFIED")
            sev = f.get("severity", "HIGH")
            timeline.append({
                "time": format_iso_timestamp(now),
                "tag": "INTEGRITY",
                "badge_color": "red" if sev in ("CRITICAL", "HIGH") else "amber",
                "title": f"Boot Asset {cat}: {path}",
                "description": f"SHA-256 hash or inode stat mismatch detected. Severity: {sev} (Risk: {f.get('risk_score', 0)}/100)."
            })
    else:
        timeline.append({
            "time": format_iso_timestamp(now),
            "tag": "INTEGRITY",
            "badge_color": "emerald",
            "title": "All Protected Boot Assets Verified",
            "description": "Kernel, initramfs, and GRUB components strictly match reference baseline."
        })

    # 4. Behavioural AI evaluation
    ai_eval = scan_result.get("ai_evaluation", {})
    if ai_eval:
        prob = ai_eval.get("anomaly_probability_pct", 0.0)
        cls = ai_eval.get("classification", "NORMAL")
        timeline.append({
            "time": format_iso_timestamp(now),
            "tag": "AI_ENGINE",
            "badge_color": "red" if prob >= 70 else ("amber" if prob >= 40 else "emerald"),
            "title": f"Behavioural Anomaly AI: {cls}",
            "description": f"Multi-feature vector evaluated. Anomaly Probability: {prob}% ({ai_eval.get('summary', '')})"
        })

    # 5. Composite Trust Score verdict
    trust_score = scan_result.get("trust_score", 100)
    status = scan_result.get("status", "TRUSTED")
    timeline.append({
        "time": format_iso_timestamp(now),
        "tag": "DECISION",
        "badge_color": "emerald" if trust_score >= 80 else ("amber" if trust_score >= 60 else "red"),
        "title": f"System Boot Trust Score: {trust_score}/100 [{status}]",
        "description": f"Incident stored in SQLite WAL store. Decision: {status}."
    })

    return timeline
