"""Transparent deterministic Boot Trust Score; it is not a probability."""
from __future__ import annotations
from typing import Any

def calculate_trust_score(results: list[Any], baseline_healthy: bool, capabilities: dict,
                          incidents: list[dict] | None = None) -> dict:
    score, factors = 100, []
    if not baseline_healthy: score -= 30; factors.append("Baseline self-integrity check failed (-30)")
    for result in results:
        if result.classification == "ANOMALOUS": score -= 20; factors.append(f"Anomalous boot event: {result.path} (-20)")
        elif result.classification == "SUSPICIOUS": score -= 10; factors.append(f"Suspicious boot event: {result.path} (-10)")
    for incident in incidents or []:
        if incident.get("decision") == "UNEXPLAINED":
            score -= 5; factors.append(f"Unexplained change: {incident.get('affected_paths', ['unknown'])[0]} (-5)")
    if not capabilities.get("secure_boot", {}).get("enabled"): factors.append("Secure Boot is not enabled (informational)")
    if not capabilities.get("tpm", {}).get("available"): factors.append("TPM unavailable (informational)")
    score = max(0, min(100, score))
    status = "TRUSTED" if score >= 90 else "MONITORED" if score >= 70 else "INVESTIGATION_REQUIRED" if score >= 40 else "HIGH_RISK"
    return {"score": score, "status": status, "meaning": "Deterministic evidence summary, not a security guarantee.", "factors": factors,
            "unresolved_incidents": sum(item.get("investigation_status") == "OPEN" for item in incidents or [])}
