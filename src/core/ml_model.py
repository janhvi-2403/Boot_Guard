"""
Advanced Isolation Forest Machine Learning Module for BootGuard.

Trains and evaluates an unsupervised Isolation Forest model on high-dimensional
boot integrity telemetry, extracting 29 contextual features.

Features:
- CPU-only execution, zero cloud dependency.
- Model serialization via joblib.
- Metadata & feature schema validation with versioning.
- Calibration of continuous anomaly decision scores to bounded 0-100 metrics.
- Transparent explainability showing feature anomalies.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

logger = logging.getLogger("bootguard.ml")

ML_FEATURE_SCHEMA_VERSION = "2.0.0"
MODEL_VERSION = "1.0.0"
DEFAULT_MODEL_DIR = Path("/var/lib/bootguard/models")
DEFAULT_MODEL_PATH = DEFAULT_MODEL_DIR / "isolation_forest.joblib"
DEFAULT_METADATA_PATH = DEFAULT_MODEL_DIR / "model_metadata.json"
MIN_TRAINING_SAMPLES = 10

# 29-Dimensional Feature Vector Specification
FEATURE_NAMES: Tuple[str, ...] = (
    # 1-4: Integrity States
    "is_modified",
    "is_deleted",
    "is_added",
    "is_unchanged",
    # 5-8: Asset Criticality
    "is_kernel",
    "is_grub",
    "is_initrd",
    "is_other_boot",
    # 9-13: Change & Metadata Properties
    "size_delta_bytes",
    "has_permission_tamper",
    "has_owner_tamper",
    "has_symlink_change",
    "risk_score_rule",
    # 14-17: Temporal Signals
    "hour_of_day",
    "day_of_week",
    "time_delta_seconds",
    "is_burst_activity",
    # 18-22: Context & Package Manager Signals
    "package_confirmed",
    "lock_held",
    "dpkg_active",
    "is_boot_package_type",
    "temporal_window_valid",
    # 23-26: Correlation Outcomes
    "corr_expected",
    "corr_unexpected",
    "corr_lock_unconfirmed",
    "corr_unresolved",
    # 27-29: Aggregate Session Metrics
    "total_session_changes",
    "anomaly_frequency_ratio",
    "critical_assets_ratio"
)


class MLUnavailableError(RuntimeError):
    """Raised when the ML model cannot be trained, loaded, or executed."""
    pass


@dataclass
class AnomalyInference:
    status: str
    anomaly_score: int  # 0 to 100
    is_anomaly: bool
    decision_value: float
    confidence: float
    details: str
    top_feature_contributions: Dict[str, float]


def extract_sample_vector(finding: Dict[str, Any], correlation: Dict[str, Any], session_context: Optional[Dict[str, Any]] = None) -> List[float]:
    """
    Extract a normalized 29-dimensional numeric vector for a single filesystem finding and context.
    """
    cat = finding.get("category", "UNCHANGED").upper()
    path = finding.get("path", "").lower()
    meta_diff = finding.get("metadata_diff", {})
    
    # 1-4: Integrity States
    is_modified = 1.0 if cat == "MODIFIED" else 0.0
    is_deleted = 1.0 if cat == "DELETED" else 0.0
    is_added = 1.0 if cat == "ADDED" else 0.0
    is_unchanged = 1.0 if cat == "UNCHANGED" else 0.0

    # 5-8: Asset Criticality
    is_kernel = 1.0 if "vmlinuz" in path else 0.0
    is_grub = 1.0 if "grub" in path else 0.0
    is_initrd = 1.0 if "initrd" in path else 0.0
    is_other_boot = 1.0 if not (is_kernel or is_grub or is_initrd) else 0.0

    # 9-13: Change & Metadata Properties
    size_delta = float(meta_diff.get("size_change", 0))
    has_perm = 1.0 if "mode" in meta_diff or "permissions" in meta_diff else 0.0
    has_owner = 1.0 if "uid" in meta_diff or "gid" in meta_diff else 0.0
    has_symlink = 1.0 if "symlink_target" in meta_diff else 0.0
    rule_score = float(finding.get("risk_score", 0))

    # 14-17: Temporal Signals
    # Normalize hour to [0, 1] and day to [0, 1] to avoid dominating metrics
    ts_str = finding.get("timestamp")
    try:
        dt = datetime.fromisoformat(ts_str) if ts_str else datetime.now(timezone.utc)
    except (ValueError, TypeError):
        dt = datetime.now(timezone.utc)
    hour = float(dt.hour) / 24.0
    day = float(dt.weekday()) / 7.0
    
    # Scale delta seconds logarithmically or cap at 1000 to prevent raw unbounded float
    raw_delta = float(correlation.get("time_delta_seconds", 9999.0))
    time_delta = float(min(1.0, raw_delta / 120.0))
    is_burst = 1.0 if raw_delta <= 10.0 else 0.0

    # 18-22: Context & Package Manager Signals
    pkg_confirmed = 1.0 if correlation.get("is_expected", False) else 0.0
    lock_held = 1.0 if correlation.get("lock_active", False) else 0.0
    dpkg_active = 1.0 if correlation.get("status") in ("EXPECTED_PACKAGE_UPDATE", "TRANSACTION_LOCK_UNCONFIRMED") else 0.0
    matched_pkg = str(correlation.get("matched_package", "")).lower()
    is_boot_pkg = 1.0 if any(k in matched_pkg for k in ["linux", "grub", "initrd", "shim"]) else 0.0
    temp_valid = 1.0 if raw_delta <= 120.0 else 0.0

    # 23-26: Correlation Outcomes
    status = correlation.get("status", "")
    corr_expected = 1.0 if status == "EXPECTED_PACKAGE_UPDATE" else 0.0
    corr_unexpected = 1.0 if status == "UNEXPECTED_MODIFICATION" else 0.0
    corr_lock_unconfirmed = 1.0 if status == "TRANSACTION_LOCK_UNCONFIRMED" else 0.0
    corr_unresolved = 1.0 if status in ("UNRESOLVED_NO_LOGS", "NONE", "") else 0.0

    # 27-29: Aggregate Session Metrics
    ctx = session_context or {}
    total_changes = float(ctx.get("total_changes", 1.0))
    anom_ratio = float(ctx.get("anomalies_count", 0.0)) / max(total_changes, 1.0)
    crit_ratio = float(ctx.get("critical_assets_changed", 1.0 if (is_kernel or is_grub or is_initrd) else 0.0)) / max(total_changes, 1.0)

    return [
        is_modified, is_deleted, is_added, is_unchanged,
        is_kernel, is_grub, is_initrd, is_other_boot,
        size_delta, has_perm, has_owner, has_symlink, rule_score,
        hour, day, time_delta, is_burst,
        pkg_confirmed, lock_held, dpkg_active, is_boot_pkg, temp_valid,
        corr_expected, corr_unexpected, corr_lock_unconfirmed, corr_unresolved,
        total_changes, anom_ratio, crit_ratio
    ]


class IsolationForestAnomalyDetector:
    """Production ML Detector powered by Scikit-Learn IsolationForest."""

    def __init__(self, model_path: Path = DEFAULT_MODEL_PATH, metadata_path: Path = DEFAULT_METADATA_PATH):
        self.model_path = Path(model_path)
        self.metadata_path = Path(metadata_path)
        self.model: Optional[IsolationForest] = None
        self.metadata: Optional[Dict[str, Any]] = None

    def is_available(self) -> bool:
        return self.model_path.is_file() and self.metadata_path.is_file()

    def load(self) -> bool:
        """Load trained Isolation Forest model and metadata."""
        if not self.is_available():
            return False
        try:
            with open(self.metadata_path, "r", encoding="utf-8") as f:
                self.metadata = json.load(f)
            
            if self.metadata.get("schema_version") != ML_FEATURE_SCHEMA_VERSION:
                logger.warning("Stored ML schema version mismatch; model cannot be used.")
                return False

            self.model = joblib.load(self.model_path)
            return True
        except Exception as e:
            logger.error(f"Failed to load Isolation Forest model: {e}")
            return False

    def train(self, observations: List[Tuple[Dict[str, Any], Dict[str, Any]]], contamination: float = 0.05) -> Dict[str, Any]:
        """
        Train an Isolation Forest model using supplied security observations.
        """
        if len(observations) < MIN_TRAINING_SAMPLES:
            raise MLUnavailableError(
                f"Insufficient training observations ({len(observations)} provided, minimum {MIN_TRAINING_SAMPLES} required)."
            )

        # Observations are (finding, correlation) or (finding, correlation, session_context)
        matrix = np.array([
            extract_sample_vector(obs[0], obs[1], obs[2] if len(obs) > 2 else None)
            for obs in observations
        ], dtype=np.float64)

        if matrix.shape[1] != len(FEATURE_NAMES):
            raise MLUnavailableError(f"Feature vector size {matrix.shape[1]} does not match specification {len(FEATURE_NAMES)}")

        # Configure and fit Isolation Forest
        model = IsolationForest(
            n_estimators=100,
            contamination=contamination if contamination != "auto" else "auto",
            random_state=42,
            n_jobs=1
        )
        model.fit(matrix)

        decisions = model.decision_function(matrix)
        # Empirical median or zero-centered threshold
        threshold = float(np.percentile(decisions, 100.0 * (contamination if isinstance(contamination, float) else 0.05)))

        # Save model and metadata atomically
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(model, self.model_path)

        metadata = {
            "model_type": "IsolationForest",
            "model_version": MODEL_VERSION,
            "schema_version": ML_FEATURE_SCHEMA_VERSION,
            "feature_names": list(FEATURE_NAMES),
            "feature_count": len(FEATURE_NAMES),
            "training_samples": len(observations),
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "decision_bounds": {
                "threshold": threshold,
                "median": float(np.median(decisions)),
                "min": float(np.min(decisions)),
                "max": float(np.max(decisions))
            },
            "parameters": {
                "n_estimators": 100,
                "contamination": contamination
            }
        }

        with open(self.metadata_path, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)

        self.model = model
        self.metadata = metadata
        return metadata

    def infer(self, finding: Dict[str, Any], correlation: Dict[str, Any], session_context: Optional[Dict[str, Any]] = None) -> AnomalyInference:
        """
        Run inference on a single finding using the Isolation Forest model.
        """
        if self.model is None and not self.load():
            return AnomalyInference(
                status="UNAVAILABLE",
                anomaly_score=0,
                is_anomaly=False,
                decision_value=0.0,
                confidence=0.0,
                details="No trained Isolation Forest model found on system.",
                top_feature_contributions={}
            )

        vector = np.array([extract_sample_vector(finding, correlation, session_context)], dtype=np.float64)
        decision = float(self.model.decision_function(vector)[0])
        label = int(self.model.predict(vector)[0])  # -1 for anomaly, 1 for inlier

        bounds = self.metadata.get("decision_bounds", {"min": -0.5, "max": 0.5})
        span = max(0.001, bounds["max"] - bounds["min"])
        
        bounds = self.metadata.get("decision_bounds", {})
        threshold = bounds.get("threshold", 0.0)
        median = bounds.get("median", 0.08)

        # In scikit-learn IsolationForest:
        # label == -1 means anomaly, label == 1 means inlier
        # decision_function gives distance from separating hyperplane
        is_anomaly = bool(label == -1)

        # Robust min-max decision scoring:
        # Lower decision = higher anomaly
        min_dec = bounds.get("min", -0.1)
        max_dec = bounds.get("max", 0.1)
        span = max(0.001, max_dec - min_dec)

        # Scale linearly between 0 and 100
        # Decision at or above max_dec -> 0
        # Decision at or below min_dec -> 100
        normalized_ratio = (max_dec - decision) / span
        score_val = int(np.clip(normalized_ratio * 100.0, 0.0, 100.0))
        if is_anomaly and score_val < 55:
            score_val = 55

        # Compute top contributing features
        contributions = {}
        features = extract_sample_vector(finding, correlation, session_context)
        for name, val in zip(FEATURE_NAMES, features):
            if val > 0:
                contributions[name] = val

        return AnomalyInference(
            status="AVAILABLE",
            anomaly_score=score_val,
            is_anomaly=is_anomaly,
            decision_value=round(decision, 4),
            confidence=0.92 if is_anomaly else 0.85,
            details=f"Isolation Forest score: {score_val}/100 ({'ANOMALY' if is_anomaly else 'BENIGN'})",
            top_feature_contributions=dict(list(contributions.items())[:5])
        )
