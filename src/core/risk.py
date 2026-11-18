"""Bounded security risk engine and trust score calculator."""

from typing import Any, Dict, List, Tuple


def calculate_finding_risk(
    finding: Dict[str, Any],
    correlation: Dict[str, Any]
) -> Tuple[int, str, List[str]]:
    """
    Calculate a bounded risk score (0-100), severity level, and justification reasons.
    Evaluates:
    - Asset role criticality
    - Change category (deletion, modification, addition, metadata)
    - Contextual package manager correlation evidence
    """
    category = finding.get("category", "UNCHANGED")
    path = finding.get("path", "").lower()
    is_expected = correlation.get("is_expected", False)
    corr_status = correlation.get("status", "")
    reasons: List[str] = []

    if category == "UNCHANGED":
        return 0, "LOW", ["File content and metadata match trusted baseline"]

    # 1. Asset criticality assessment
    is_kernel = "vmlinuz" in path
    is_grub = "grub" in path
    is_initrd = "initrd" in path

    if is_kernel:
        reasons.append("Monitored asset is a Linux Kernel executable image")
        base_weight = 40
    elif is_grub:
        reasons.append("Monitored asset is a GRUB bootloader configuration/binary")
        base_weight = 35
    elif is_initrd:
        reasons.append("Monitored asset is an Initial Ramdisk (initramfs) image")
        base_weight = 30
    else:
        reasons.append("Monitored asset is a boot support or configuration file")
        base_weight = 20

    score = base_weight

    # 2. Change category weighting
    if category == "DELETED":
        score += 35
        reasons.append("Critical asset was deleted from the filesystem")
    elif category == "MODIFIED":
        score += 30
        reasons.append("Cryptographic hash mismatch detected against baseline")
    elif category == "ADDED":
        score += 25
        reasons.append("Unexpected new file introduced into protected directory")
    elif category == "METADATA_CHANGED":
        score += 15
        reasons.append("File permissions or ownership attributes altered")
    elif category == "UNREADABLE":
        score += 25
        reasons.append("File cannot be verified due to permission/IO error")

    # Additional penalty if metadata was also tampered alongside content modification
    meta_diff = finding.get("metadata_diff", {})
    if "mode" in meta_diff:
        score += 15
        reasons.append(f"Permissions modified: {meta_diff['mode']['expected']} -> {meta_diff['mode']['observed']}")

    # 3. Contextual correlation adjustment
    if is_expected:
        score = max(5, score - 50)
        reasons.append(f"Legitimate administrative package update verified ({correlation.get('matched_package', 'DPKG')})")
    elif corr_status == "TRANSACTION_LOCK_UNCONFIRMED":
        score += 10
        reasons.append("Package manager lock was active during modification, but target package commit is unconfirmed")
    else:
        score += 25
        reasons.append("No corresponding package manager transaction found in correlation window")

    # Bound score strictly to [0, 100]
    final_score = max(0, min(100, score))

    if final_score >= 75:
        severity = "CRITICAL"
    elif final_score >= 50:
        severity = "HIGH"
    elif final_score >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return final_score, severity, reasons


def compute_system_trust_score(evaluated_findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Compute overall composite system trust score from a list of evaluated findings.
    
    IMPORTANT: The Trust Score is a deterministic, heuristic rule-based indicator (0-100)
    summarizing observed integrity findings and correlation evidence.
    It is NOT a mathematically or statistically calibrated probability of compromise.
    """
    if not evaluated_findings:
        return {
            "trust_score": 100,
            "status": "TRUSTED",
            "summary": "No findings recorded; system files align with baseline",
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0
        }

    total_penalty = 0
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for f in evaluated_findings:
        sev = f.get("severity", "LOW")
        counts[sev] = counts.get(sev, 0) + 1
        
        # Non-linear penalty accumulation
        if sev == "CRITICAL":
            total_penalty += 40
        elif sev == "HIGH":
            total_penalty += 25
        elif sev == "MEDIUM":
            total_penalty += 15
        elif sev == "LOW" and f.get("category") != "UNCHANGED":
            total_penalty += 5

    trust = max(0, 100 - total_penalty)

    # Any critical finding or low trust requires investigation
    if counts["CRITICAL"] > 0 or trust < 60:
        status = "INVESTIGATION_REQUIRED"
    elif counts["HIGH"] > 0 or trust < 85:
        status = "ELEVATED_RISK"
    else:
        status = "TRUSTED"

    return {
        "trust_score": trust,
        "status": status,
        "critical_count": counts["CRITICAL"],
        "high_count": counts["HIGH"],
        "medium_count": counts["MEDIUM"],
        "low_count": counts["LOW"]
    }
