"""Lightweight, versioned ML anomaly layer for BootGuard Phase 3.

The module trains only on observations supplied by the caller (normally real
``events.jsonl`` records).  It never reads the legacy synthetic report files.
Scores are anomaly-distance indicators, not attack probabilities.
"""
from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from event_loader import SecurityEvent
from feature_engine import EventFeatures, extract_features_with_context

ML_FEATURE_SCHEMA_VERSION = 1
MODEL_VERSION = 1
MODEL_DIR = Path("/var/lib/bootguard")
MODEL_PATH = MODEL_DIR / "bootguard_anomaly_model.joblib"
METADATA_PATH = MODEL_DIR / "ml_model_metadata.json"
MIN_TRAINING_OBSERVATIONS = 10

FEATURE_NAMES = (
    "integrity_modified", "integrity_missing", "integrity_untracked",
    "integrity_unchanged", "protected_file", "risk_score",
    "risk_level_numeric", "event_type_numeric", "operation_count",
    "event_hour", "event_day_of_week", "time_since_previous_event",
    "time_since_previous_missing", "path_frequency", "component_frequency",
    "modification_count", "rare_path", "rare_component",
    "repeated_modification", "burst_activity", "package_managed",
    "dpkg_activity", "apt_activity", "journal_activity", "boot_proximity",
    "kernel_package_activity", "correlation_expected", "correlation_unexpected",
    "suspicious_activity_score",
)

RISK_VALUES = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
EVENT_TYPES = {"": 0, "INTEGRITY_CHECK": 1, "FILESYSTEM_EVENT": 2, "OVERFLOW_RESCAN": 3}
COMPONENTS = {"UNKNOWN": 0, "KERNEL": 1, "INITRD": 2, "SYSTEM_MAP": 3,
              "CONFIG": 4, "GRUB_CFG": 5, "GRUB_ENV": 6, "GRUB_MOD": 7,
              "GRUB_FONT": 8, "GRUB_LOCALE": 9, "OTHER_BOOT": 10}


class MLUnavailableError(RuntimeError):
    """Raised when a model cannot safely be trained or used."""


@dataclass(frozen=True)
class MLPrediction:
    status: str
    anomaly_score: Optional[int]
    is_anomaly: Optional[bool]
    detail: str


def _profile_count(profile: Optional[dict], name: str, key: str) -> int:
    if not isinstance(profile, dict):
        return 0
    values = profile.get(name, {})
    return int(values.get(key, 0)) if isinstance(values, dict) else 0


def feature_vector(feature: EventFeatures, profile: Optional[dict] = None) -> list[float]:
    """Return the exact numeric vector described by :data:`FEATURE_NAMES`."""
    status = feature.integrity_status.upper()
    path_count = _profile_count(profile, "path_event_counts", feature.path)
    component_count = _profile_count(profile, "component_distribution", feature.component)
    total = max(int((profile or {}).get("source_event_count", 0)), 1)
    seconds = float(feature.seconds_since_previous_event)
    return [
        float(status == "MODIFIED"), float(status == "MISSING"),
        float(status == "UNTRACKED"), float(status == "UNCHANGED"),
        float(feature.is_protected_file), float(feature.risk_score),
        float(RISK_VALUES.get(feature.risk.upper(), 0)),
        float(EVENT_TYPES.get(feature.event_type.upper(), 0)),
        float(sum((feature.has_create, feature.has_modify, feature.has_close_write,
                   feature.has_delete, feature.has_move, feature.has_attrib))),
        float(feature.hour), float(feature.day_of_week), max(seconds, 0.0),
        float(seconds < 0), float(path_count / total), float(component_count / total),
        float(feature.file_modify_count), float(0 < path_count <= 2),
        float(0 < component_count <= 2), float(feature.file_modify_count > 1),
        float(feature.burst_flag), float(feature.package_managed),
        float(feature.dpkg_activity), float(feature.apt_activity),
        float(feature.journal_package_activity or feature.journal_boot_activity or feature.journal_kernel_activity),
        float(feature.current_boot_session), float(feature.kernel_package_activity),
        float(feature.correlation_classification == "EXPECTED"),
        float(feature.correlation_classification == "UNEXPECTED"),
        float(feature.suspicious_activity_score),
    ]


def build_feature_matrix(events: list[SecurityEvent], profile: Optional[dict] = None,
                         system_context: Any = None) -> tuple[list[EventFeatures], np.ndarray]:
    features = extract_features_with_context(events, system_context=system_context)
    matrix = np.asarray([feature_vector(item, profile) for item in features], dtype=float)
    if matrix.ndim != 2 or (len(features) and matrix.shape[1] != len(FEATURE_NAMES)):
        raise MLUnavailableError("ML feature schema validation failed")
    return features, matrix


def _atomic_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        os.replace(temporary, path)
        os.chmod(path, 0o644)
    except Exception:
        try: os.unlink(temporary)
        except OSError: pass
        raise


def train_model(events: list[SecurityEvent], profile: Optional[dict] = None, system_context: Any = None,
                model_path: Path = MODEL_PATH, metadata_path: Path = METADATA_PATH) -> dict:
    """Fit and persist a CPU-only Isolation Forest on supplied observations."""
    features, matrix = build_feature_matrix(events, profile, system_context)
    if len(features) < MIN_TRAINING_OBSERVATIONS:
        raise MLUnavailableError(
            f"Insufficient real BootGuard observations: {len(features)} available; "
            f"{MIN_TRAINING_OBSERVATIONS} required."
        )
    model = IsolationForest(n_estimators=100, contamination="auto", random_state=42, n_jobs=1)
    model.fit(matrix)
    decisions = model.decision_function(matrix)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    try: os.chmod(model_path, 0o644)
    except OSError: pass
    metadata = {
        "model_type": "IsolationForest", "model_version": MODEL_VERSION,
        "feature_schema_version": ML_FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES), "training_timestamp": datetime.now(timezone.utc).isoformat(),
        "training_event_count": len(features), "training_source": "REAL_BOOTGUARD_DATA",
        "score_range": {"minimum": float(decisions.min()), "maximum": float(decisions.max())},
        "fit_success": True, "prediction_success": True,
        "confidence": "LIMITED" if len(features) < 30 else "OBSERVATIONAL",
    }
    _atomic_json(metadata_path, metadata)
    return metadata


def load_model(model_path: Path = MODEL_PATH, metadata_path: Path = METADATA_PATH) -> tuple[Any, dict]:
    if not model_path.is_file() or not metadata_path.is_file():
        raise MLUnavailableError("No trained BootGuard ML model is available")
    with metadata_path.open(encoding="utf-8") as handle:
        metadata = json.load(handle)
    if metadata.get("feature_schema_version") != ML_FEATURE_SCHEMA_VERSION or metadata.get("feature_names") != list(FEATURE_NAMES):
        raise MLUnavailableError("Stored model feature schema does not match this BootGuard version")
    return joblib.load(model_path), metadata


def predict(features: list[EventFeatures], profile: Optional[dict] = None,
            model_path: Path = MODEL_PATH, metadata_path: Path = METADATA_PATH) -> dict[str, MLPrediction]:
    try:
        model, metadata = load_model(model_path, metadata_path)
    except MLUnavailableError as exc:
        return {item.event_id: MLPrediction("UNAVAILABLE", None, None, str(exc)) for item in features}
    matrix = np.asarray([feature_vector(item, profile) for item in features], dtype=float)
    if matrix.ndim != 2 or matrix.shape[1] != len(FEATURE_NAMES):
        return {item.event_id: MLPrediction("UNAVAILABLE", None, None, "Incoming ML feature schema is invalid") for item in features}
    raw = model.decision_function(matrix)
    labels = model.predict(matrix)
    bounds = metadata["score_range"]
    span = float(bounds["maximum"]) - float(bounds["minimum"])
    results: dict[str, MLPrediction] = {}
    for item, decision, label in zip(features, raw, labels):
        score = 0 if span <= 0 else round(100 * (float(bounds["maximum"]) - float(decision)) / span)
        results[item.event_id] = MLPrediction("AVAILABLE", max(0, min(100, score)), bool(label == -1),
                                              "Isolation Forest comparison with learned BootGuard observations")
    return results


def combine_rule_and_ml(results: list[Any], features: list[EventFeatures], profile: Optional[dict] = None,
                        model_path: Path = MODEL_PATH, metadata_path: Path = METADATA_PATH) -> list[Any]:
    """Add bounded ML evidence to mutable Phase 2 results without replacing rules."""
    predictions = predict(features, profile, model_path, metadata_path)
    for result in results:
        prediction = predictions.get(result.event_id, MLPrediction("UNAVAILABLE", None, None, "No event feature"))
        result.context["ml_status"] = prediction.status
        result.context["ml_anomaly_score"] = prediction.anomaly_score
        result.context["rule_score"] = result.score
        result.context["ml_detail"] = prediction.detail
        if prediction.status == "AVAILABLE" and prediction.is_anomaly and prediction.anomaly_score is not None:
            contribution = max(1, round(prediction.anomaly_score * 0.25))
            result.score = min(100, result.score + contribution)
            result.reasons.append(f"ML evidence: Isolation Forest marked this behavior unusual ({prediction.anomaly_score}/100).")
        elif prediction.status == "AVAILABLE":
            result.reasons.append(f"ML evidence: behavior is within the learned baseline ({prediction.anomaly_score}/100).")
        result.classification = "ANOMALOUS" if result.score >= 55 else "SUSPICIOUS" if result.score >= 25 else "NORMAL"
    return results
