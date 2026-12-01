"""
Local, privacy-preserving behavioural anomaly detection engine for BootGuard.

Evaluates multi-dimensional boot-chain modification events against established
BOSS Linux administrative patterns using a local statistical / distance-based model.
Runs entirely offline without cloud dependencies or heavy external libraries.
"""

import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from src.core.ml_model import IsolationForestAnomalyDetector
except ImportError:
    IsolationForestAnomalyDetector = None


# Baseline profile of legitimate BOSS Linux package updates (e.g., linux-image upgrades).
# Features: [kernel_changed, initramfs_changed, grub_changed, new_file, removed_file,
#            package_confirmed, temporal_delta_sec, metadata_tampered, change_count]
LEGITIMATE_UPDATE_CENTROID = {
    "kernel_changed": 1.0,
    "initramfs_changed": 1.0,
    "grub_changed": 0.5,
    "new_file": 0.1,
    "removed_file": 0.0,
    "package_confirmed": 1.0,
    "temporal_delta_norm": 0.1,  # within 120s window (normalized to 0-1)
    "metadata_tampered": 0.0,
    "change_count_norm": 0.3
}

# Feature weights representing security criticality
FEATURE_WEIGHTS = {
    "unauthorized_kernel": 0.45,      # Kernel modified WITHOUT package confirmation
    "unauthorized_grub": 0.30,        # GRUB modified WITHOUT package confirmation
    "unauthorized_initrd": 0.25,      # Initramfs modified WITHOUT package confirmation
    "temporal_mismatch": 0.20,        # Changes outside package transaction window
    "metadata_drift": 0.15,           # Permission/ownership changes alongside modification
    "file_deletion": 0.30,            # Boot asset unexpectedly deleted
    "untracked_new_file": 0.20,       # Unknown binary added to /boot
    "unconfirmed_lock_spoof": 0.25    # Lock active without log confirmation
}


def extract_event_features(
    findings: List[Dict[str, Any]],
    correlation: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Extract a structured feature vector from integrity findings and correlation context.
    """
    has_kernel = False
    has_grub = False
    has_initrd = False
    new_files = 0
    deleted_files = 0
    modified_files = 0
    metadata_changes = 0

    for f in findings:
        cat = f.get("category", "")
        path = f.get("path", "").lower()

        if "vmlinuz" in path:
            has_kernel = True
        elif "grub" in path:
            has_grub = True
        elif "initrd" in path:
            has_initrd = True

        if cat == "ADDED":
            new_files += 1
        elif cat == "DELETED":
            deleted_files += 1
        elif cat == "MODIFIED":
            modified_files += 1
        elif cat == "METADATA_CHANGED":
            metadata_changes += 1

        if f.get("metadata_diff"):
            metadata_changes += 1

    is_expected = correlation.get("is_expected", False)
    corr_status = correlation.get("status", "NONE")
    delta_sec = correlation.get("time_delta_seconds", 9999)

    return {
        "kernel_changed": 1 if has_kernel else 0,
        "grub_changed": 1 if has_grub else 0,
        "initramfs_changed": 1 if has_initrd else 0,
        "new_files": new_files,
        "deleted_files": deleted_files,
        "modified_files": modified_files,
        "metadata_changes": metadata_changes,
        "package_confirmed": 1 if is_expected else 0,
        "lock_active": 1 if correlation.get("lock_active", False) else 0,
        "correlation_status": corr_status,
        "time_delta_seconds": delta_sec,
        "total_changes": len(findings)
    }


def evaluate_behavioural_anomaly(
    findings: List[Dict[str, Any]],
    correlation: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Compute local behavioural anomaly score, anomaly probability, and explainable feature contributions.
    """
    # Clean baseline: no changes
    if not findings or all(f.get("category") == "UNCHANGED" for f in findings):
        return {
            "anomaly_score": 0.0,
            "anomaly_probability_pct": 1.2,
            "classification": "NORMAL",
            "confidence": 0.99,
            "feature_contributions": {},
            "radar_metrics": {
                "Integrity Deviation": 0.0,
                "Context Mismatch": 0.0,
                "Sequence Anomaly": 0.0,
                "Temporal Outlier": 0.0,
                "Asset Criticality": 0.0,
                "Metadata Drift": 0.0
            },
            "summary": "Behaviour consistent with static verified baseline."
        }

    features = extract_event_features(findings, correlation)
    raw_score = 0.0
    contributions: Dict[str, float] = {}

    is_package_confirmed = features["package_confirmed"] == 1
    corr_status = features["correlation_status"]

    # 1. Critical Asset Anomaly Scoring
    if features["kernel_changed"] and not is_package_confirmed:
        penalty = FEATURE_WEIGHTS["unauthorized_kernel"]
        raw_score += penalty
        contributions["Kernel modified without authentic package transaction"] = round(penalty * 100, 1)

    if features["grub_changed"] and not is_package_confirmed:
        penalty = FEATURE_WEIGHTS["unauthorized_grub"]
        raw_score += penalty
        contributions["GRUB bootloader altered without package manager authorization"] = round(penalty * 100, 1)

    if features["initramfs_changed"] and not is_package_confirmed:
        penalty = FEATURE_WEIGHTS["unauthorized_initrd"]
        raw_score += penalty
        contributions["Initramfs altered without package manager authorization"] = round(penalty * 100, 1)

    # 2. Deletion Anomaly
    if features["deleted_files"] > 0:
        penalty = FEATURE_WEIGHTS["file_deletion"]
        raw_score += penalty
        contributions[f"{features['deleted_files']} protected boot file(s) deleted"] = round(penalty * 100, 1)

    # 3. Untracked file introduced
    if features["new_files"] > 0:
        penalty = FEATURE_WEIGHTS["untracked_new_file"]
        raw_score += penalty
        contributions[f"{features['new_files']} untracked file(s) introduced into /boot"] = round(penalty * 100, 1)

    # 4. Context & Temporal Anomaly
    if not is_package_confirmed:
        if corr_status == "TRANSACTION_LOCK_UNCONFIRMED":
            penalty = FEATURE_WEIGHTS["unconfirmed_lock_spoof"]
            raw_score += penalty
            contributions["Suspicious active DPKG lock without package log corroboration"] = round(penalty * 100, 1)
        else:
            penalty = FEATURE_WEIGHTS["temporal_mismatch"]
            raw_score += penalty
            contributions["Modifications occurred outside legitimate maintenance window"] = round(penalty * 100, 1)
    else:
        # Legitimate package discount
        raw_score = max(0.05, raw_score - 0.40)
        contributions["Legitimate DPKG package transaction verified (Discount applied)"] = -40.0

    # 5. Metadata drift penalty
    if features["metadata_changes"] > 0 and not is_package_confirmed:
        penalty = FEATURE_WEIGHTS["metadata_drift"]
        raw_score += penalty
        contributions[f"{features['metadata_changes']} file(s) have modified permissions or ownership"] = round(penalty * 100, 1)

    # Sigmoid calibration to map score to probability
    clamped_raw = max(0.0, min(1.2, raw_score))
    # Sigmoidal mapping centered around 0.45 threshold
    anomaly_prob = 1.0 / (1.0 + math.exp(-6.0 * (clamped_raw - 0.45)))
    anomaly_prob_pct = round(anomaly_prob * 100.0, 1)

    if anomaly_prob_pct >= 70.0:
        classification = "CRITICAL_ANOMALY"
    elif anomaly_prob_pct >= 35.0:
        classification = "SUSPICIOUS_DRIFT"
    else:
        classification = "BENIGN_UPDATE"

    # Query Isolation Forest if available
    ml_inference_data = {"status": "UNAVAILABLE", "score": None}
    if IsolationForestAnomalyDetector is not None:
        try:
            detector = IsolationForestAnomalyDetector()
            if detector.is_available():
                # Score the most critical finding in the session
                primary_finding = next((f for f in findings if f.get("category") != "UNCHANGED"), findings[0])
                inf = detector.infer(primary_finding, correlation)
                ml_inference_data = {
                    "status": inf.status,
                    "score": inf.anomaly_score,
                    "is_anomaly": inf.is_anomaly,
                    "decision_value": inf.decision_value,
                    "details": inf.details,
                    "top_features": inf.top_feature_contributions
                }
                if inf.is_anomaly:
                    contributions["Isolation Forest Machine Learning Anomaly Score"] = float(inf.anomaly_score)
        except Exception:
            pass

    # Radar metrics for visualization (0.0 to 1.0 scale)
    radar = {
        "Integrity Deviation": min(1.0, (features["modified_files"] * 0.4) + (features["deleted_files"] * 0.5)),
        "Context Mismatch": 0.1 if is_package_confirmed else (0.85 if corr_status != "TRANSACTION_LOCK_UNCONFIRMED" else 0.75),
        "Sequence Anomaly": 0.1 if is_package_confirmed else min(1.0, 0.4 + (features["new_files"] * 0.3)),
        "Temporal Outlier": 0.1 if is_package_confirmed else 0.9,
        "Asset Criticality": min(1.0, (features["kernel_changed"] * 0.6) + (features["grub_changed"] * 0.4)),
        "Metadata Drift": min(1.0, features["metadata_changes"] * 0.5)
    }

    return {
        "anomaly_score": round(clamped_raw, 3),
        "anomaly_probability_pct": anomaly_prob_pct,
        "classification": classification,
        "confidence": 0.94 if (anomaly_prob_pct > 80 or anomaly_prob_pct < 20) else 0.82,
        "feature_contributions": contributions,
        "radar_metrics": radar,
        "isolation_forest": ml_inference_data,
        "summary": (
            f"High-confidence behavioural anomaly ({anomaly_prob_pct}% probability). "
            f"Event sequence diverges from standard BOSS Linux update patterns."
            if anomaly_prob_pct >= 50
            else f"Low anomaly score ({anomaly_prob_pct}% probability). Event sequence consistent with normal administration."
        )
    }
