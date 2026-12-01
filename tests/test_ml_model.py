"""Unit tests for BootGuard Isolation Forest ML module."""

import json
from pathlib import Path
import pytest

from src.core.ml_model import (
    FEATURE_NAMES,
    IsolationForestAnomalyDetector,
    MLUnavailableError,
    extract_sample_vector
)


def test_feature_vector_dimension():
    finding = {
        "category": "MODIFIED",
        "path": "/boot/vmlinuz-6.1.0-51-amd64",
        "risk_score": 85,
        "metadata_diff": {"size_change": 2048, "mode": {"expected": "0644", "observed": "0755"}}
    }
    correlation = {
        "is_expected": False,
        "status": "UNEXPECTED_MODIFICATION",
        "time_delta_seconds": 350.0
    }
    vec = extract_sample_vector(finding, correlation)
    assert len(vec) == 29
    assert len(vec) == len(FEATURE_NAMES)
    # Check that kernel flag is set
    assert vec[4] == 1.0  # is_kernel


def test_isolation_forest_training_and_inference(temp_state_dir):
    model_path = temp_state_dir / "isolation_forest.joblib"
    metadata_path = temp_state_dir / "model_metadata.json"

    detector = IsolationForestAnomalyDetector(model_path=model_path, metadata_path=metadata_path)
    assert not detector.is_available()

    # Reject training with insufficient samples (< 10)
    few_observations = [({"category": "UNCHANGED", "path": "/boot/grub/grub.cfg"}, {}) for _ in range(5)]
    with pytest.raises(MLUnavailableError):
        detector.train(few_observations)

    # Train with 15 samples exhibiting realistic variance in size and timestamps
    observations = []
    for i in range(15):
        f = {
            "category": "UNCHANGED",
            "path": f"/boot/vmlinuz-6.1.0-{i}",
            "risk_score": 0,
            "metadata_diff": {"size_change": i * 10}
        }
        c = {"is_expected": True, "status": "EXPECTED_PACKAGE_UPDATE", "time_delta_seconds": 10.0 + i}
        observations.append((f, c))

    meta = detector.train(observations, contamination=0.1)
    assert meta["model_type"] == "IsolationForest"
    assert meta["feature_count"] == 29
    assert model_path.exists()
    assert metadata_path.exists()
    assert detector.is_available()

    # Test inference on inlier (sample from the central training cluster)
    normal_finding = {"category": "UNCHANGED", "path": "/boot/vmlinuz-6.1.0-7", "risk_score": 0}
    normal_corr = {"is_expected": True, "status": "EXPECTED_PACKAGE_UPDATE", "time_delta_seconds": 17.0}
    inf_normal = detector.infer(normal_finding, normal_corr)
    assert inf_normal.status == "AVAILABLE"
    assert not inf_normal.is_anomaly
    assert inf_normal.anomaly_score < 40

    # Test inference on outlier (kernel tampering, unexpected modification)
    tamper_finding = {
        "category": "MODIFIED",
        "path": "/boot/vmlinuz-6.1.0-99",
        "risk_score": 95,
        "metadata_diff": {"size_change": 999999, "mode": {"observed": "0777"}}
    }
    tamper_corr = {"is_expected": False, "status": "UNEXPECTED_MODIFICATION", "time_delta_seconds": 8000.0}
    inf_tamper = detector.infer(tamper_finding, tamper_corr)
    assert inf_tamper.status == "AVAILABLE"
    assert inf_tamper.anomaly_score > inf_normal.anomaly_score
