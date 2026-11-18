"""Host security capability auditor for TPM, Secure Boot, IMA, and Auditd."""

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict


def probe_tpm() -> Dict[str, Any]:
    """Check TPM 2.0 device nodes and tooling availability."""
    tpm_dev = Path("/dev/tpm0")
    tpm_rm = Path("/dev/tpmrm0")
    tpm2_tool = shutil.which("tpm2_pcrread") or shutil.which("tpm2_getcap")

    dev_present = tpm_dev.exists() or tpm_rm.exists()

    if not dev_present and not tpm2_tool:
        return {
            "status": "UNAVAILABLE",
            "present": False,
            "device_nodes": False,
            "tools_installed": False,
            "details": "No TPM device node (/dev/tpm0) or tpm2-tools found"
        }

    pcr_accessible = False
    details = []
    if dev_present:
        details.append(f"TPM device node detected ({tpm_dev if tpm_dev.exists() else tpm_rm})")
    if tpm2_tool:
        details.append(f"tpm2-tools executable found ({tpm2_tool})")

    return {
        "status": "AVAILABLE" if dev_present else "PARTIAL",
        "present": dev_present,
        "device_nodes": dev_present,
        "tools_installed": bool(tpm2_tool),
        "details": "; ".join(details)
    }


def probe_secure_boot() -> Dict[str, Any]:
    """Check UEFI Secure Boot status via efivars or mokutil."""
    efi_dir = Path("/sys/firmware/efi")
    if not efi_dir.exists():
        return {
            "status": "NOT_SUPPORTED",
            "enabled": False,
            "firmware_type": "BIOS/Legacy",
            "details": "System booted in Legacy BIOS mode; UEFI Secure Boot unavailable"
        }

    mokutil = shutil.which("mokutil")
    if mokutil:
        try:
            res = subprocess.run([mokutil, "--sb-state"], capture_output=True, text=True, timeout=3)
            out = res.stdout.strip().lower()
            if "secureboot enabled" in out:
                return {
                    "status": "ENABLED",
                    "enabled": True,
                    "firmware_type": "UEFI",
                    "details": "UEFI Secure Boot is actively enabled"
                }
            elif "secureboot disabled" in out:
                return {
                    "status": "DISABLED",
                    "enabled": False,
                    "firmware_type": "UEFI",
                    "details": "UEFI supported but Secure Boot is disabled"
                }
        except (subprocess.SubprocessError, OSError):
            pass

    return {
        "status": "UNTESTED",
        "enabled": False,
        "firmware_type": "UEFI",
        "details": "UEFI runtime detected but unable to determine Secure Boot state without mokutil/root"
    }


def probe_ima() -> Dict[str, Any]:
    """Check Linux Integrity Measurement Architecture (IMA) status."""
    ima_dir = Path("/sys/kernel/security/ima")
    if not ima_dir.exists():
        return {
            "status": "UNAVAILABLE",
            "enabled": False,
            "details": "IMA securityfs interface (/sys/kernel/security/ima) not present"
        }

    policy_file = ima_dir / "policy"
    mlog_file = ima_dir / "ascii_runtime_measurements"

    has_policy = policy_file.exists()
    has_log = mlog_file.exists()

    return {
        "status": "AVAILABLE" if has_log else "PRESENT_INACTIVE",
        "enabled": has_log,
        "policy_active": has_policy,
        "details": f"IMA active: measurement log {'present' if has_log else 'empty/restricted'}"
    }


def probe_audit() -> Dict[str, Any]:
    """Check Linux Audit framework (auditd) status."""
    auditctl = shutil.which("auditctl")
    if not auditctl:
        return {
            "status": "TOOLS_MISSING",
            "enabled": False,
            "details": "auditctl utility not installed"
        }

    try:
        res = subprocess.run([auditctl, "-s"], capture_output=True, text=True, timeout=3)
        if "enabled 1" in res.stdout or "enabled 2" in res.stdout:
            return {
                "status": "ACTIVE",
                "enabled": True,
                "details": "Linux audit subsystem is actively logging syscalls"
            }
        else:
            return {
                "status": "DISABLED",
                "enabled": False,
                "details": f"Audit subsystem present but not active: {res.stdout.strip()[:60]}"
            }
    except (subprocess.SubprocessError, PermissionError, OSError) as e:
        return {
            "status": "RESTRICTED",
            "enabled": False,
            "details": f"Cannot query auditctl without elevated permissions: {e}"
        }


def audit_host_capabilities() -> Dict[str, Any]:
    """Perform a comprehensive, non-destructive audit of host security primitives."""
    return {
        "tpm": probe_tpm(),
        "secure_boot": probe_secure_boot(),
        "ima": probe_ima(),
        "audit": probe_audit()
    }
