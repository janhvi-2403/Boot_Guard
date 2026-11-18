"""Unit tests for cryptographic integrity scanner and metadata extractor."""

import os
from pathlib import Path
from src.core.integrity import calculate_sha256, extract_file_metadata, scan_directory


def test_calculate_sha256_regular_file(temp_boot_dir):
    kernel_file = temp_boot_dir / "vmlinuz-6.1.0-25-amd64"
    digest, err = calculate_sha256(kernel_file)
    assert err is None
    assert isinstance(digest, str)
    assert len(digest) == 64


def test_calculate_sha256_missing_file(temp_boot_dir):
    missing_file = temp_boot_dir / "nonexistent-kernel"
    digest, err = calculate_sha256(missing_file)
    assert digest is None
    assert err is not None


def test_extract_file_metadata(temp_boot_dir):
    grub_file = temp_boot_dir / "grub" / "grub.cfg"
    meta = extract_file_metadata(grub_file)
    assert meta["status"] == "ACCESSIBLE"
    assert meta["type"] == "REGULAR"
    assert meta["sha256"] is not None
    assert meta["size"] > 0
    assert "mode" in meta
    assert "uid" in meta


def test_scan_directory(temp_boot_dir):
    inventory = scan_directory(temp_boot_dir)
    # Check that regular files and directories are inventoried
    paths = list(inventory.keys())
    assert any("vmlinuz" in p for p in paths)
    assert any("initrd" in p for p in paths)
    assert any("grub.cfg" in p for p in paths)
