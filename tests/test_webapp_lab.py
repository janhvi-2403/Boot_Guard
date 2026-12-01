"""Regression tests for the Attack Lab and the core fixes it surfaced."""
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.core.baseline import build_baseline_record, generate_baseline_key, save_signed_baseline
from src.core.correlation import correlate_finding, dpkg_event_package, is_boot_package
from src.core.scanner import compare_file_state, scan_against_baseline
from src.webapp.lab import AttackLab, build_newc_cpio


def _ev(action, details, dt=None):
    dt = dt or datetime.now(timezone.utc)
    return {"timestamp": dt.isoformat(), "dt": dt, "action": action, "details": details}


# --------------------------------------------------------------- correlation
@pytest.mark.parametrize("name,expected", [
    ("linux-image-6.1.0-51-amd64", True), ("grub-pc", True), ("grub2-common", True),
    ("initramfs-tools", True), ("shim-signed", True),
    ("node-set-immediate-shim", False), ("libsystemd0", False), ("python3-grubby", False),
])
def test_boot_package_matching_is_exact(name, expected):
    assert is_boot_package(name) is expected


def test_dpkg_status_lines_use_second_token():
    assert dpkg_event_package({"action": "status", "details": "installed grub-pc:amd64 2.06-13"}) == "grub-pc"
    assert dpkg_event_package({"action": "upgrade", "details": "linux-image-6.1.0-51-amd64:amd64 1 2"}) == "linux-image-6.1.0-51-amd64"


def test_lookalike_package_does_not_authorise_kernel_change():
    now = datetime.now(timezone.utc)
    corr = correlate_finding("/boot/vmlinuz-6.1.0-51-amd64", now.isoformat(),
                             [_ev("install", "node-set-immediate-shim:all <none> 0.1", now)])
    assert corr["is_expected"] is False
    assert corr["status"] == "UNEXPECTED_MODIFICATION"


# ------------------------------------------------------------------- scanner
def test_type_substitution_is_reported_as_modification():
    base = {"path": "/boot/initrd.img", "type": "REGULAR", "sha256": "a" * 64, "mode": "0o100644",
            "permissions": "-rw-r--r--", "uid": 0, "gid": 0, "symlink_target": None}
    cur = {**base, "type": "SYMLINK", "sha256": None, "mode": "0o120777", "permissions": "lrwxrwxrwx",
           "symlink_target": "/tmp/evil", "status": "ACCESSIBLE"}
    res = compare_file_state(base, cur)
    assert res["category"] == "MODIFIED"
    assert "SYMLINK" in res["details"]


def test_added_files_reported_once_in_nested_tree(tmp_path):
    root = tmp_path / "boot"
    (root / "grub" / "fonts").mkdir(parents=True)
    (root / "vmlinuz").write_bytes(b"k")
    (root / "grub" / "fonts" / "a.pf2").write_bytes(b"f")
    payload = build_baseline_record([root])
    (root / "grub" / "fonts" / "evil.pf2").write_bytes(b"x")
    added = [f for f in scan_against_baseline(payload) if f["category"] == "ADDED"]
    assert len(added) == 1 and added[0]["path"].endswith("evil.pf2")


# ---------------------------------------------------------------------- cpio
def test_newc_cpio_structure():
    data = build_newc_cpio([("scripts/x", b"payload", 0o100755)])
    assert data.startswith(b"070701")
    assert b"scripts/x\0" in data and b"TRAILER!!!" in data
    assert len(data) % 512 == 0


# ----------------------------------------------------------------------- lab
@pytest.fixture
def lab(tmp_path):
    real = tmp_path / "realboot"
    (real / "grub").mkdir(parents=True)
    k = "6.1.0-51-amd64"
    (real / f"vmlinuz-{k}").write_bytes(os.urandom(9000))
    (real / f"initrd.img-{k}").write_bytes(os.urandom(5000))
    (real / f"config-{k}").write_text("CONFIG_X=y\n")
    (real / "grub" / "grub.cfg").write_text(f"menuentry 'BOSS' {{\n\tlinux\t/vmlinuz-{k} root=/dev/sda1 ro quiet\n}}\n")
    (real / "grub" / "grubenv").write_bytes(b"# GRUB Environment Block\n" + b"#" * (1024 - 25))
    logs = tmp_path / "log"
    logs.mkdir()
    (logs / "dpkg.log").write_text("2026-01-01 10:00:00 install grub-pc:amd64 <none> 2.06\n")
    lab = AttackLab(state_root=tmp_path / "state", real_boot=real, dpkg_log_dir=logs)
    lab.kernel_version = lambda: k  # host kernel differs from fixture
    yield lab
    lab._stop_monitor()


@pytest.mark.parametrize("attack,category", [
    ("kernel_trojan", "MODIFIED"), ("grub_init_bash", "MODIFIED"), ("initramfs_backdoor", "MODIFIED"),
    ("rogue_kernel", "ADDED"), ("evidence_deletion", "DELETED"), ("timestomp_grubenv", "MODIFIED"),
])
def test_attacks_are_detected_as_critical(lab, attack, category):
    r = lab.run_attack(attack, record=False)
    assert r["verdict"]["level"] == "CRITICAL"
    assert any(f["category"] == category and f["severity"] == "CRITICAL" for f in r["findings"])


def test_timestomp_keeps_size_and_mtime_but_is_caught(lab):
    r = lab.run_attack("timestomp_grubenv", record=False)
    (path, before), = r["before"].items()
    after = r["after"][path]
    assert before["size"] == after["size"] and before["mtime"] == after["mtime"]
    assert before["sha256"] != after["sha256"]


@pytest.mark.parametrize("attack,status", [("baseline_forgery", "INVALID_SIGNATURE"), ("key_deletion", "KEY_MISSING")])
def test_trust_root_attacks_fail_closed(lab, attack, status):
    r = lab.run_attack(attack, record=False)
    assert r["verification"]["status"] == status
    assert r["verdict"]["level"] == "BLOCKED" and r["findings"] == []


def test_remediation_restores_trust(lab):
    lab.run_attack("kernel_trojan", record=False)
    out = lab.remediate()
    assert out["status"] == "DONE"
    assert out["verdict_after"]["level"] == "TRUSTED" and out["trust_after"]["trust_score"] == 100


def test_clean_lab_is_trusted_after_restore(lab):
    lab.run_attack("rogue_kernel", record=False)
    r = lab.run_attack("clean", record=False)
    assert r["verdict"]["level"] == "TRUSTED" and not r["findings"]


@pytest.mark.skipif(sys.platform.startswith("win"), reason="symlink creation needs privileges on Windows")
def test_symlink_hijack_detected(lab):
    r = lab.run_attack("symlink_hijack", record=False)
    assert any(f["category"] == "MODIFIED" and "SYMLINK" in f["details"] for f in r["findings"])


def test_cli_scan_refuses_without_key(tmp_path, capsys):
    from src import cli
    boot = tmp_path / "boot"
    boot.mkdir()
    (boot / "vmlinuz").write_bytes(b"k")
    key = tmp_path / "k.key"
    generate_baseline_key(key)
    save_signed_baseline(build_baseline_record([boot]), tmp_path / "b.json", key)
    key.unlink()

    class A:
        baseline, key, db, json = str(tmp_path / "b.json"), str(tmp_path / "k.key"), str(tmp_path / "x.db"), False
    assert cli.cmd_scan(A()) == 1
    assert "cannot be authenticated" in capsys.readouterr().err
