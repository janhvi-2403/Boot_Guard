"""Unit tests for risk engine and trust score calculation."""

from src.core.risk import calculate_finding_risk, compute_system_trust_score


def test_risk_unchanged_file():
    finding = {"path": "/boot/vmlinuz-6.1.0-25-amd64", "category": "UNCHANGED"}
    corr = {"is_expected": False}
    score, severity, reasons = calculate_finding_risk(finding, corr)

    assert score == 0
    assert severity == "LOW"
    assert len(reasons) > 0


def test_risk_unexpected_kernel_modification():
    finding = {"path": "/boot/vmlinuz-6.1.0-25-amd64", "category": "MODIFIED"}
    corr = {"is_expected": False, "status": "UNEXPECTED_MODIFICATION"}
    score, severity, reasons = calculate_finding_risk(finding, corr)

    # Base weight 40 + category 30 + unexpected 25 = 95 -> CRITICAL
    assert score >= 75
    assert severity == "CRITICAL"
    assert any("Kernel" in r for r in reasons)
    assert any("No corresponding package manager" in r for r in reasons)


def test_risk_expected_kernel_update_discounted():
    finding = {"path": "/boot/vmlinuz-6.1.0-25-amd64", "category": "MODIFIED"}
    corr = {
        "is_expected": True,
        "status": "EXPECTED_PACKAGE_UPDATE",
        "matched_package": "linux-image-6.1.0-25-amd64"
    }
    score, severity, reasons = calculate_finding_risk(finding, corr)

    # Expected package update discounts risk
    assert score < 50
    assert severity in ("LOW", "MEDIUM")
    assert any("Legitimate administrative package update" in r for r in reasons)


def test_risk_unconfirmed_lock_not_fully_discounted():
    finding = {"path": "/boot/vmlinuz-6.1.0-25-amd64", "category": "MODIFIED"}
    corr = {
        "is_expected": False,
        "status": "TRANSACTION_LOCK_UNCONFIRMED"
    }
    score, severity, reasons = calculate_finding_risk(finding, corr)

    # Should NOT get full discount; risk remains elevated
    assert score > 50
    assert any("unconfirmed" in r.lower() for r in reasons)


def test_compute_system_trust_score():
    findings = [
        {"severity": "CRITICAL", "category": "MODIFIED"},
        {"severity": "LOW", "category": "UNCHANGED"}
    ]
    summary = compute_system_trust_score(findings)
    assert summary["trust_score"] < 70
    assert summary["status"] == "INVESTIGATION_REQUIRED"
    assert summary["critical_count"] == 1
