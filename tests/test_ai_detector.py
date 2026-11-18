"""Unit tests for BootGuard local AI behavioural anomaly detector."""

from src.core.ai_detector import evaluate_behavioural_anomaly, extract_event_features


def test_ai_detector_clean_baseline():
    findings = [{"category": "UNCHANGED", "path": "/boot/vmlinuz-demo"}]
    correlation = {"is_expected": True, "status": "CLEAN"}
    res = evaluate_behavioural_anomaly(findings, correlation)
    assert res["classification"] == "NORMAL"
    assert res["anomaly_probability_pct"] < 5.0
    assert res["anomaly_score"] == 0.0


def test_ai_detector_unauthorized_kernel_tamper():
    findings = [{
        "category": "MODIFIED",
        "path": "/boot/vmlinuz-6.1.0-51-amd64",
        "metadata_diff": {"mode": {"expected": "0644", "observed": "0755"}}
    }]
    correlation = {"is_expected": False, "status": "UNEXPECTED_MODIFICATION"}
    res = evaluate_behavioural_anomaly(findings, correlation)
    assert res["classification"] == "CRITICAL_ANOMALY"
    assert res["anomaly_probability_pct"] >= 75.0
    assert "Kernel modified without authentic package transaction" in res["feature_contributions"]


def test_ai_detector_legitimate_update():
    findings = [
        {"category": "MODIFIED", "path": "/boot/vmlinuz-6.1.0-51-amd64"},
        {"category": "MODIFIED", "path": "/boot/initrd.img-6.1.0-51-amd64"}
    ]
    correlation = {
        "is_expected": True,
        "status": "EXPECTED_UPDATE",
        "matched_package": "linux-image-6.1.0-51-amd64",
        "time_delta_seconds": 12
    }
    res = evaluate_behavioural_anomaly(findings, correlation)
    assert res["classification"] == "BENIGN_UPDATE"
    assert res["anomaly_probability_pct"] < 40.0
    assert any("Legitimate DPKG" in k for k in res["feature_contributions"])


def test_ai_detector_unconfirmed_lock_spoof():
    findings = [{"category": "MODIFIED", "path": "/boot/grub/grub.cfg"}]
    correlation = {
        "is_expected": False,
        "status": "TRANSACTION_LOCK_UNCONFIRMED",
        "lock_active": True
    }
    res = evaluate_behavioural_anomaly(findings, correlation)
    assert res["anomaly_probability_pct"] >= 50.0
    assert any("Suspicious active DPKG lock" in k for k in res["feature_contributions"])
