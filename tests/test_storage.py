"""Unit tests for SQLite incident storage and audit trail."""

from pathlib import Path
import pytest
from src.core.storage import IncidentStore, StorageCorruptionError


def test_incident_store_lifecycle(temp_state_dir):
    db_file = temp_state_dir / "test_bootguard.db"
    store = IncidentStore(db_file)

    # Log an audit action
    store.log_audit_action("BASELINE_CREATED", "operator_root", "Initial baseline established")

    # Record a scan session with findings
    findings = [
        {
            "path": "/boot/vmlinuz-test",
            "category": "MODIFIED",
            "severity": "CRITICAL",
            "risk_score": 95,
            "expected_sha256": "aaaa",
            "observed_sha256": "bbbb",
            "details": "Hash mismatch",
            "reasons": ["Kernel modified without package transaction"],
            "correlation": {"status": "UNEXPECTED_MODIFICATION"}
        },
        {
            "path": "/boot/grub/grub.cfg",
            "category": "UNCHANGED",
            "severity": "LOW",
            "risk_score": 0,
            "expected_sha256": "cccc",
            "observed_sha256": "cccc",
            "details": "Matches baseline",
            "reasons": ["Matches baseline"],
            "correlation": {}
        }
    ]

    trust_summary = {"trust_score": 65, "status": "INVESTIGATION_REQUIRED"}
    store.record_scan_session(
        session_id="session-001",
        started_at="2026-10-26T14:00:00Z",
        completed_at="2026-10-26T14:00:02Z",
        trust_summary=trust_summary,
        findings=findings
    )

    # Query all findings
    all_findings = store.query_findings()
    assert len(all_findings) == 2

    # Query by severity filter
    critical_only = store.query_findings(severity="CRITICAL")
    assert len(critical_only) == 1
    assert critical_only[0]["path"] == "/boot/vmlinuz-test"
    assert critical_only[0]["risk_score"] == 95
    assert len(critical_only[0]["reasons"]) == 1

    # Query with bounded limits
    bounded = store.query_findings(limit=1)
    assert len(bounded) == 1

    # Query sessions
    sessions = store.get_recent_sessions()
    assert len(sessions) == 1
    assert sessions[0]["session_id"] == "session-001"
    assert sessions[0]["trust_score"] == 65


def test_corrupted_database_handling(temp_state_dir):
    """Verify that accessing a corrupted SQLite file raises StorageCorruptionError safely without silent loss."""
    db_file = temp_state_dir / "corrupted.db"
    db_file.write_bytes(b"NOT_A_VALID_SQLITE_DATABASE_HEADER_DATA")

    with pytest.raises(StorageCorruptionError):
        IncidentStore(db_file)
