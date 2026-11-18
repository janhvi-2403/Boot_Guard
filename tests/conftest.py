"""Shared test fixtures and isolated temporary environments."""

import os
import shutil
import tempfile
from pathlib import Path
import pytest


@pytest.fixture
def temp_boot_dir():
    """Create a simulated /boot directory structure in a temporary location."""
    temp_dir = tempfile.mkdtemp(prefix="bg_test_boot_")
    boot_path = Path(temp_dir)

    # Populate mock boot assets
    vmlinuz = boot_path / "vmlinuz-6.1.0-25-amd64"
    vmlinuz.write_bytes(b"ELF_KERNEL_MOCK_IMAGE_DATA_1234567890")

    initrd = boot_path / "initrd.img-6.1.0-25-amd64"
    initrd.write_bytes(b"GZIP_INITRAMFS_MOCK_DATA_9876543210")

    grub_dir = boot_path / "grub"
    grub_dir.mkdir(parents=True)
    grub_cfg = grub_dir / "grub.cfg"
    grub_cfg.write_text("menuentry 'BOSS GNU/Linux' { linux /vmlinuz; initrd /initrd.img }")

    yield boot_path

    shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.fixture
def temp_state_dir():
    """Create a temporary state directory for baseline, key, and database."""
    temp_dir = tempfile.mkdtemp(prefix="bg_test_state_")
    state_path = Path(temp_dir)

    yield state_path

    shutil.rmtree(temp_dir, ignore_errors=True)
