"""Detect actual platform security capabilities without claiming their presence."""
from __future__ import annotations
import os
from pathlib import Path
from system_context import run_command

def _secure_boot() -> dict:
    efi = Path("/sys/firmware/efi").exists()
    result = {"available": efi, "enabled": False, "status": "UNAVAILABLE"}
    if not efi:
        result["status"] = "UNAVAILABLE (system was not booted via UEFI)"
        return result
    mokutil = run_command(["mokutil", "--sb-state"])
    if not mokutil["success"]:
        result["status"] = "AVAILABLE (UEFI detected; Secure Boot state unavailable)"
        return result
    text = mokutil["stdout"].lower()
    result["enabled"] = "enabled" in text and "disabled" not in text
    result["status"] = "ENABLED" if result["enabled"] else "DISABLED"
    return result

def _tpm() -> dict:
    devices = sorted(Path("/sys/class/tpm").glob("tpm*"))
    result = {"available": bool(devices), "version": None, "status": "UNAVAILABLE"}
    if not devices:
        return result
    version_file = devices[0] / "device" / "description"
    try: result["version"] = version_file.read_text(encoding="utf-8", errors="replace").strip() or "DETECTED"
    except OSError: result["version"] = "DETECTED"
    result["status"] = "AVAILABLE"
    return result

def _ima() -> dict:
    path = Path("/sys/kernel/security/ima")
    enabled = path.exists() and (path / "policy").exists()
    return {"available": path.exists(), "enabled": enabled,
            "status": "ENABLED" if enabled else ("AVAILABLE (not enabled)" if path.exists() else "UNAVAILABLE")}

def collect_capabilities() -> dict:
    """Return only evidence observable on this host."""
    return {
        "secure_boot": _secure_boot(), "tpm": _tpm(), "ima": _ima(),
        "systemd": {"available": Path("/run/systemd/system").exists(), "status": "AVAILABLE" if Path("/run/systemd/system").exists() else "UNAVAILABLE"},
        "journald": {"available": Path("/run/log/journal").exists() or Path("/var/log/journal").exists(), "status": "AVAILABLE" if Path("/run/log/journal").exists() or Path("/var/log/journal").exists() else "UNAVAILABLE"},
        "apt": {"available": Path("/usr/bin/apt").exists(), "status": "AVAILABLE" if Path("/usr/bin/apt").exists() else "UNAVAILABLE"},
        "dpkg": {"available": Path("/usr/bin/dpkg-query").exists(), "status": "AVAILABLE" if Path("/usr/bin/dpkg-query").exists() else "UNAVAILABLE"},
        "inotify": {"available": os.name == "posix", "status": "AVAILABLE" if os.name == "posix" else "UNAVAILABLE"},
    }
