"""System context and package manager event correlation subsystem."""

import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DPKG_LOG_DEFAULT = Path("/var/log/dpkg.log")
DPKG_LOCK_DEFAULT = Path("/var/lib/dpkg/lock-frontend")


def is_package_manager_active(lock_path: Path = DPKG_LOCK_DEFAULT) -> bool:
    """
    Check if dpkg or apt is currently holding a frontend transaction lock.
    Uses non-blocking fcntl on POSIX systems.
    """
    lock_file = Path(lock_path)
    if not lock_file.exists():
        return False
    try:
        import fcntl
        with open(lock_file, "r") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(f, fcntl.LOCK_UN)
                return False  # Able to acquire lock -> package manager not running
            except (BlockingIOError, OSError):
                return True  # Lock held by another process
    except (ImportError, OSError):
        return False


def parse_dpkg_log(
    log_path: Path = DPKG_LOG_DEFAULT,
    max_lines: int = 500
) -> List[Dict[str, Any]]:
    """
    Parse /var/log/dpkg.log and /var/log/dpkg.log.1 to extract recent package transactions.
    Lines format: YYYY-MM-DD HH:MM:SS action package version [status]
    Accounts for local system timezone versus UTC.
    """
    candidate_paths = [Path(log_path), Path(str(log_path) + ".1")]
    lines: List[str] = []

    for p in candidate_paths:
        if p.exists() and p.is_file():
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    lines.extend(f.readlines())
            except (PermissionError, OSError):
                continue

    if not lines:
        return []

    lines = lines[-max_lines:]
    events = []
    pattern = re.compile(r"^(\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2})\s+(\w+)\s+(.+)$")

    # Determine local system timezone offset
    local_tz = datetime.now().astimezone().tzinfo

    for line in lines:
        line = line.strip()
        m = pattern.match(line)
        if m:
            ts_str, action, rest = m.groups()
            try:
                # DPKG logs are written in local system time
                dt_local = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=local_tz)
                dt_utc = dt_local.astimezone(timezone.utc)
            except (ValueError, OSError):
                continue

            events.append({
                "timestamp": dt_utc.isoformat(),
                "dt": dt_utc,
                "action": action,
                "details": rest
            })

    return events


def correlate_finding(
    file_path: str,
    event_timestamp_iso: str,
    dpkg_events: List[Dict[str, Any]],
    lock_active: bool = False,
    window_seconds: int = 120
) -> Dict[str, Any]:
    """
    Correlate a filesystem finding with package manager activity.
    Rule: An active lock alone is NOT conclusive authorization.
    Requires specific matching package actions or explicit corroboration.
    """
    try:
        event_dt = datetime.fromisoformat(event_timestamp_iso)
    except (ValueError, TypeError):
        event_dt = datetime.now(timezone.utc)

    # Boot asset keywords
    boot_pkg_keywords = ["linux-image", "grub", "initramfs-tools", "systemd", "shim"]
    target_lower = file_path.lower()

    # Search for temporal match in dpkg log within correlation window
    for pkg_event in reversed(dpkg_events):
        diff = abs((event_dt - pkg_event["dt"]).total_seconds())
        if diff <= window_seconds:
            details_lower = pkg_event["details"].lower()
            if any(k in details_lower for k in boot_pkg_keywords):
                return {
                    "status": "EXPECTED_PACKAGE_UPDATE",
                    "confidence": "HIGH",
                    "is_expected": True,
                    "matched_package": pkg_event["details"],
                    "time_delta_seconds": diff,
                    "requires_investigation": False,
                    "rationale": f"Correlated with logged package action '{pkg_event['action']}' within {diff:.1f}s"
                }

    # If lock is active but no matching package log is confirmed:
    if lock_active:
        return {
            "status": "TRANSACTION_LOCK_UNCONFIRMED",
            "confidence": "LOW",
            "is_expected": False,  # Cautious: lock alone does not prove this file was authorized
            "matched_package": "Active DPKG/APT Lock (Unconfirmed Target)",
            "requires_investigation": True,
            "rationale": "Package manager lock active, but no matching package commit logged for this asset"
        }

    # No package manager evidence exists
    if not dpkg_events:
        return {
            "status": "UNRESOLVED_NO_LOGS",
            "confidence": "LOW",
            "is_expected": False,
            "matched_package": None,
            "requires_investigation": True,
            "rationale": "No package manager audit records accessible for temporal correlation"
        }

    # File changed, logs exist, but no package action occurred in window
    return {
        "status": "UNEXPECTED_MODIFICATION",
        "confidence": "HIGH",
        "is_expected": False,
        "matched_package": None,
        "requires_investigation": True,
        "rationale": "No corresponding package manager activity found in correlation window"
    }
