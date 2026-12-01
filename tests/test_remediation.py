"""Unit tests for Alert Dispatcher and Remediation Engine."""

import json
from pathlib import Path
import pytest

from src.core.alerts import AlertDispatcher
from src.core.remediation import RemediationEngine
from src.core.integrity import calculate_sha256


def test_alert_dispatcher_dispatch(temp_state_dir):
    alert_log = temp_state_dir / "alerts.jsonl"
    dispatcher = AlertDispatcher(alert_log_path=alert_log)

    finding = {
        "severity": "CRITICAL",
        "risk_score": 95,
        "path": "/boot/vmlinuz-malicious",
        "category": "MODIFIED",
        "reasons": ["Kernel compromised"]
    }

    alert = dispatcher.emit_alert(finding, context={"session_id": "test-sess"})
    assert alert["severity"] == "CRITICAL"
    assert alert["risk_score"] == 95
    assert "JSONL_FILE" in alert["dispatched_channels"]
    assert alert_log.exists()

    lines = alert_log.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["path"] == "/boot/vmlinuz-malicious"


def test_remediation_engine_backup_and_rollback(temp_boot_dir, temp_state_dir):
    quarantine_dir = temp_state_dir / "quarantine"
    backup_dir = temp_state_dir / "backup"
    engine = RemediationEngine(quarantine_dir=quarantine_dir, backup_dir=backup_dir)

    target_kernel = temp_boot_dir / "vmlinuz-6.1.0-25-amd64"
    clean_hash, _ = calculate_sha256(target_kernel)

    # 1. Cache clean backup
    ok, backup_path = engine.backup_baseline_asset(target_kernel)
    assert ok
    assert Path(backup_path).exists()

    # 2. Tamper the file (attacker overwrites kernel)
    target_kernel.write_bytes(b"MALICIOUS_TROJAN_PAYLOAD_DATA")
    tampered_hash, _ = calculate_sha256(target_kernel)
    assert tampered_hash != clean_hash

    # 3. Rollback
    result = engine.rollback_file(target_kernel, expected_sha256=clean_hash)
    assert result["status"] == "SUCCESS"
    assert result["action"] == "RESTORED"

    # 4. Verify file is restored to clean state
    restored_hash, _ = calculate_sha256(target_kernel)
    assert restored_hash == clean_hash

    # 5. Verify tampered version was quarantined
    quarantined_files = list(quarantine_dir.glob("*.quarantined_*"))
    assert len(quarantined_files) >= 1
