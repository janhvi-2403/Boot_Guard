"""Adversarial security validation and boundary edge-case tests."""

import json
import os
from pathlib import Path
from src.core.baseline import (
    build_baseline_record,
    generate_baseline_key,
    load_and_verify_baseline,
    save_signed_baseline
)
from src.core.integrity import extract_file_metadata
from src.core.scanner import scan_against_baseline


def test_adversarial_file_replacement_detected(temp_boot_dir, temp_state_dir):
    """Verify that replacing a binary with trojan content triggers a cryptographic MODIFIED finding."""
    base_file = temp_state_dir / "baseline.json"
    key_file = temp_state_dir / "baseline.key"

    generate_baseline_key(key_file)
    record = build_baseline_record([temp_boot_dir])
    save_signed_baseline(record, base_file, key_file)

    payload, status, _ = load_and_verify_baseline(base_file, key_file)
    assert status == "VALID"

    # Adversary replaces kernel binary with malicious payload
    kernel_file = temp_boot_dir / "vmlinuz-6.1.0-25-amd64"
    kernel_file.write_bytes(b"MALICIOUS_ROOTKIT_REPLACED_PAYLOAD")

    findings = scan_against_baseline(payload)
    modified = [f for f in findings if f["category"] == "MODIFIED"]
    assert len(modified) == 1
    assert "vmlinuz" in modified[0]["path"]
    assert modified[0]["expected_sha256"] != modified[0]["observed_sha256"]


def test_adversarial_file_deletion_detected(temp_boot_dir, temp_state_dir):
    """Verify that deleting a protected boot asset triggers a DELETED finding."""
    base_file = temp_state_dir / "baseline.json"
    key_file = temp_state_dir / "baseline.key"

    generate_baseline_key(key_file)
    record = build_baseline_record([temp_boot_dir])
    save_signed_baseline(record, base_file, key_file)

    payload, _, _ = load_and_verify_baseline(base_file, key_file)

    # Adversary removes initramfs
    initrd_file = temp_boot_dir / "initrd.img-6.1.0-25-amd64"
    initrd_file.unlink()

    findings = scan_against_baseline(payload)
    deleted = [f for f in findings if f["category"] == "DELETED"]
    assert len(deleted) == 1
    assert "initrd" in deleted[0]["path"]


def test_adversarial_metadata_and_content_tampering_both_captured(temp_boot_dir, temp_state_dir):
    """Verify that both content hash diff AND metadata diff are recorded when both are tampered."""
    base_file = temp_state_dir / "baseline.json"
    key_file = temp_state_dir / "baseline.key"

    generate_baseline_key(key_file)
    record = build_baseline_record([temp_boot_dir])
    save_signed_baseline(record, base_file, key_file)

    payload, _, _ = load_and_verify_baseline(base_file, key_file)

    # Adversary alters content
    kernel_file = temp_boot_dir / "vmlinuz-6.1.0-25-amd64"
    kernel_file.write_bytes(b"NEW_TAMPERED_BYTES_AND_CHANGED_SIZE_12345678901234567890")

    findings = scan_against_baseline(payload)
    modified = [f for f in findings if f["category"] == "MODIFIED"]
    assert len(modified) == 1
    assert "size_change" in modified[0]["metadata_diff"]


def test_symlink_traversal_boundary_enforcement(temp_boot_dir, temp_state_dir):
    """Verify that a symlink pointing outside the monitored boundary is inspected safely without escaping."""
    outside_secret = temp_state_dir / "sensitive_secret.txt"
    outside_secret.write_text("SUPER_SECRET_HOST_DATA")

    # Create symlink inside mock boot pointing outside
    symlink_attack = temp_boot_dir / "escape_link"
    try:
        symlink_attack.symlink_to(outside_secret)
    except OSError:
        # On platforms without unprivileged symlink creation, skip link creation
        return

    meta = extract_file_metadata(symlink_attack, root_boundary=temp_boot_dir)
    # The file type must be recognized as SYMLINK, not read as the regular target file
    assert meta["type"] == "SYMLINK"
    assert meta["symlink_target"] == str(outside_secret)
    # sha256 of the target content must NOT be read or leak target bytes
    assert meta.get("sha256") is None


def test_malformed_baseline_json_rejection(temp_state_dir):
    """Verify that corrupted or invalid baseline files are rejected fail-closed."""
    bad_base = temp_state_dir / "corrupted_baseline.json"
    bad_base.write_text("{ malformed json content !!!")
    key_file = temp_state_dir / "baseline.key"

    payload, status, err = load_and_verify_baseline(bad_base, key_file)
    assert status == "MALFORMED"
    assert payload is None
    assert err is not None
