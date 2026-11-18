"""Explainable justification and human-readable security report generator."""

from typing import Any, Dict, List


def format_finding_explanation(finding: Dict[str, Any]) -> str:
    """
    Format a single finding with clear administrative justification.
    """
    path = finding.get("path", "UNKNOWN")
    severity = finding.get("severity", "LOW")
    risk_score = finding.get("risk_score", 0)
    category = finding.get("category", "UNKNOWN")
    reasons = finding.get("reasons", [])
    correlation = finding.get("correlation", {})

    lines = [
        f"[{severity}] File: {path}",
        f"  Category:    {category}",
        f"  Risk Score:  {risk_score}/100",
        f"  Correlation: {correlation.get('status', 'NONE')}",
        "  Justification Reasons:"
    ]
    for r in reasons:
        lines.append(f"    - {r}")

    if finding.get("expected_sha256") and finding.get("observed_sha256"):
        lines.append(f"  Expected SHA-256: {finding['expected_sha256'][:16]}...")
        lines.append(f"  Observed SHA-256: {finding['observed_sha256'][:16]}...")

    return "\n".join(lines)


def generate_scan_summary_text(
    trust_summary: Dict[str, Any],
    findings: List[Dict[str, Any]]
) -> str:
    """
    Generate an executive human-readable summary of a completed scan.
    """
    trust = trust_summary.get("trust_score", 100)
    status = trust_summary.get("status", "TRUSTED")

    # Render a text progress bar
    filled = int(trust / 10)
    empty = 10 - filled
    bar = ("#" * filled) + ("-" * empty)

    lines = [
        "===========================================================",
        "           BOOTGUARD SECURITY INTELLIGENCE REPORT          ",
        "===========================================================",
        f"SYSTEM BOOT TRUST SCORE: [{bar}] {trust}/100",
        f"OVERALL STATUS:          {status}",
        "-----------------------------------------------------------",
        f"Findings Summary: {len(findings)} total inspected",
        f"  Critical: {trust_summary.get('critical_count', 0)}",
        f"  High:     {trust_summary.get('high_count', 0)}",
        f"  Medium:   {trust_summary.get('medium_count', 0)}",
        f"  Low:      {trust_summary.get('low_count', 0)}",
        "-----------------------------------------------------------",
        "DETAILED FINDINGS:"
    ]

    anomalies = [f for f in findings if f.get("category") != "UNCHANGED"]
    if not anomalies:
        lines.append("  All monitored files strictly match the trusted baseline.")
    else:
        for f in anomalies:
            lines.append(format_finding_explanation(f))
            lines.append("")

    lines.append("===========================================================")
    return "\n".join(lines)
