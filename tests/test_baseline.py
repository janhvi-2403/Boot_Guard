"""Unit tests for authenticated baseline creation and verification."""

import json
import os
from pathlib import Path
from src.core.baseline import (
    build_baseline_record,
    canonicalize_json,
    generate_baseline_key,
    load_and_verify_baseline,
    load_baseline_key,
    save_signed_baseline,
    verify_baseline_signature
)


def test_canonical_json_sorting():
    obj1 = {"b": 2, "a": 1}
    obj2 = {"a": 1, "b": 2}
    assert canonicalize_json(obj1) == canonicalize_json(obj2)
    assert canonicalize_json(obj1) == b'{"a":1,"b":2}'


def test_baseline_save_fails_without_key(temp_boot_dir, temp_state_dir):
    base_file = temp_state_dir / "baseline.json"
    key_file = temp_state_dir / "missing_baseline.key"

    record = build_baseline_record([temp_boot_dir], operator="test_admin")
    saved, err = save_signed_baseline(record, base_file, key_file)
    assert saved is False
    assert "not found" in err.lower()


def test_baseline_create_and_verify_valid(temp_boot_dir, temp_state_dir):
    base_file = temp_state_dir / "baseline.json"
    key_file = temp_state_dir / "baseline.key"

    # Explicitly generate key
    key, err = generate_baseline_key(key_file)
    assert err is None
    assert key is not None
    assert len(key) == 32

    # Attempting to overwrite existing key must be rejected
    _, overwrite_err = generate_baseline_key(key_file)
    assert overwrite_err is not None
    assert "already exists" in overwrite_err.lower()

    record = build_baseline_record([temp_boot_dir], operator="test_admin")
    assert record["file_count"] > 0

    saved, err = save_signed_baseline(record, base_file, key_file)
    assert saved is True
    assert err is None
    assert base_file.exists()

    payload, status, err = load_and_verify_baseline(base_file, key_file)
    assert status == "VALID"
    assert err is None
    assert payload["file_count"] == record["file_count"]


def test_truncated_key_rejection(temp_state_dir):
    key_file = temp_state_dir / "truncated.key"
    key_file.write_bytes(b"short_16_byte_k!")  # Only 16 bytes (< 32 required)
    if os.name == "posix":
        os.chmod(key_file, 0o600)

    loaded, err = load_baseline_key(key_file)
    assert loaded is None
    assert "truncated" in err.lower()


def test_baseline_tampered_payload_rejected(temp_boot_dir, temp_state_dir):
    base_file = temp_state_dir / "baseline.json"
    key_file = temp_state_dir / "baseline.key"

    generate_baseline_key(key_file)
    record = build_baseline_record([temp_boot_dir])
    save_signed_baseline(record, base_file, key_file)

    # Tamper with the saved baseline content
    with open(base_file, "r") as f:
        data = json.load(f)

    # Alter payload maliciously
    data["payload"]["files"]["/injected/malicious/file"] = {"sha256": "bad"}

    with open(base_file, "w") as f:
        json.dump(data, f)

    # Verification must fail
    payload, status, err = load_and_verify_baseline(base_file, key_file)
    assert status == "INVALID_SIGNATURE"
    assert "mismatch" in err.lower()
