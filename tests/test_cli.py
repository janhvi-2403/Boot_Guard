"""Integration tests for the BootGuard CLI interface."""

import json
from pathlib import Path
from src.cli import main
import pytest


def test_cli_keygen_and_create_verify(temp_boot_dir, temp_state_dir, monkeypatch):
    base_file = temp_state_dir / "cli_baseline.json"
    key_file = temp_state_dir / "cli_baseline.key"

    # Test keygen
    monkeypatch.setattr("sys.argv", [
        "bootguard", "baseline", "keygen",
        "--out", str(key_file)
    ])
    ret = main()
    assert ret == 0
    assert key_file.exists()

    # Test baseline creation
    monkeypatch.setattr("sys.argv", [
        "bootguard", "baseline", "create",
        "--paths", str(temp_boot_dir),
        "--out", str(base_file),
        "--key", str(key_file)
    ])
    ret = main()
    assert ret == 0
    assert base_file.exists()

    # Test baseline verification
    monkeypatch.setattr("sys.argv", [
        "bootguard", "baseline", "verify",
        "--baseline", str(base_file),
        "--key", str(key_file)
    ])
    ret = main()
    assert ret == 0


def test_cli_create_with_auto_key(temp_boot_dir, temp_state_dir, monkeypatch):
    base_file = temp_state_dir / "auto_baseline.json"
    key_file = temp_state_dir / "auto_baseline.key"

    monkeypatch.setattr("sys.argv", [
        "bootguard", "baseline", "create",
        "--paths", str(temp_boot_dir),
        "--out", str(base_file),
        "--key", str(key_file),
        "--auto-key"
    ])
    ret = main()
    assert ret == 0
    assert base_file.exists()
    assert key_file.exists()


def test_cli_scan_clean(temp_boot_dir, temp_state_dir, monkeypatch):
    base_file = temp_state_dir / "cli_baseline.json"
    key_file = temp_state_dir / "cli_baseline.key"
    db_file = temp_state_dir / "cli_events.db"

    # Create baseline with auto-key
    monkeypatch.setattr("sys.argv", [
        "bootguard", "baseline", "create",
        "--paths", str(temp_boot_dir),
        "--out", str(base_file),
        "--key", str(key_file),
        "--auto-key"
    ])
    main()

    # Perform scan on clean directory
    monkeypatch.setattr("sys.argv", [
        "bootguard", "scan",
        "--baseline", str(base_file),
        "--key", str(key_file),
        "--db", str(db_file)
    ])
    ret = main()
    assert ret == 0
    assert db_file.exists()

    # Query report
    monkeypatch.setattr("sys.argv", [
        "bootguard", "report",
        "--db", str(db_file),
        "--json"
    ])
    ret = main()
    assert ret == 0


def test_cli_audit_capabilities(monkeypatch):
    monkeypatch.setattr("sys.argv", [
        "bootguard", "audit-capabilities"
    ])
    ret = main()
    assert ret == 0
