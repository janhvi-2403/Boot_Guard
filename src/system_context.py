#!/usr/bin/env python3
"""
BootGuard System Context Collector
===================================

Phase 2 - System Context Collection

Collects REAL operating-system evidence around a BootGuard event.

Purpose
-------
A change in /boot does not automatically mean an attack.

Example:

    /boot/config-6.1.0-51-amd64 changed
              |
              +-- Was a kernel package changed?
              +-- Was APT running?
              +-- Was DPKG running?
              +-- Was initramfs regenerated?
              +-- Were related journal messages generated?
              +-- Is the file package-managed?
              |
              v
        Structured context
              |
              v
        event_correlation.py

IMPORTANT
---------
This module ONLY collects evidence.

It does NOT decide:

    safe
    malicious
    attack

The later analysis layers make those decisions.

Data sources
------------
    /proc/uptime
    /var/log/dpkg.log
    /var/log/apt/history.log*
    journalctl
    dpkg-query
    systemctl

Main design goals
-----------------
    1. Real operating-system evidence.
    2. Event-time-aware correlation.
    3. No synthetic production events.
    4. Deterministic output.
    5. Backward-compatible context structure.
    6. Safe failure handling.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable


# ============================================================================
# CONFIGURATION
# ============================================================================

# Investigation window around the BootGuard event.
#
# Example:
#
#       event = 13:13:41
#
#       investigate:
#
#       13:08:41 ---------------- 13:13:41 ---------------- 13:18:41
#
# This is deliberately symmetric.
CONTEXT_WINDOW_SECONDS = 300


# APT history directory.
APT_HISTORY_DIR = Path("/var/log/apt")


# DPKG activity log.
DPKG_LOG = Path("/var/log/dpkg.log")


# Maximum number of retained log entries.
MAX_LOG_LINES = 200


# Maximum package-event entries returned to correlation.
MAX_PACKAGE_EVENTS = 100


# Maximum journal entries returned.
MAX_JOURNAL_EVENTS = 200


# Prevent commands from hanging BootGuard.
COMMAND_TIMEOUT_SECONDS = 5


# ============================================================================
# LOGGING
# ============================================================================

logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] %(message)s",
)

logger = logging.getLogger(
    "bootguard.system_context"
)


# ============================================================================
# COMMAND EXECUTION
# ============================================================================

def run_command(
    command: list[str],
    timeout: int = COMMAND_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """
    Safely execute a local Linux command.

    Returns a structured result instead of raising exceptions.
    """

    try:

        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

        return {
            "success": completed.returncode == 0,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "error": None,
        }

    except subprocess.TimeoutExpired:

        return {
            "success": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": "command_timeout",
        }

    except FileNotFoundError:

        return {
            "success": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": "command_not_found",
        }

    except PermissionError:

        return {
            "success": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": "permission_denied",
        }

    except (AttributeError, OSError) as exc:

        return {
            "success": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": str(exc),
        }


# ============================================================================
# TIME HELPERS
# ============================================================================

def utc_now() -> datetime:
    """Return current UTC time."""

    return datetime.now(
        timezone.utc
    )


def iso_timestamp(
    value: datetime | None = None,
) -> str:
    """
    Convert datetime to ISO-8601 UTC format.
    """

    if value is None:

        value = utc_now()

    return value.astimezone(
        timezone.utc
    ).isoformat()


def ensure_utc(
    value: datetime,
) -> datetime:
    """
    Ensure a datetime is timezone-aware and represented in UTC.
    """

    if value.tzinfo is None:

        # A naive datetime is interpreted as local system time.
        local_timezone = datetime.now().astimezone().tzinfo

        value = value.replace(
            tzinfo=local_timezone
        )

    return value.astimezone(
        timezone.utc
    )


# ============================================================================
# LOG TIMESTAMP PARSING
# ============================================================================

def parse_dpkg_timestamp(
    line: str,
) -> datetime | None:
    """
    Parse timestamps from /var/log/dpkg.log.

    Typical Debian format:

        2026-08-30 13:10:42 install package:amd64 1.0 1.1

    DPKG logs normally contain local system time without an explicit
    timezone. We therefore interpret the timestamp in the system's
    local timezone and convert it to UTC.
    """

    if not line:

        return None

    match = re.match(
        r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})",
        line,
    )

    if not match:

        return None

    timestamp_text = match.group(1)

    try:

        parsed = datetime.strptime(
            timestamp_text,
            "%Y-%m-%d %H:%M:%S",
        )

        local_timezone = (
            datetime.now().astimezone().tzinfo
        )

        parsed = parsed.replace(
            tzinfo=local_timezone
        )

        return parsed.astimezone(
            timezone.utc
        )

    except ValueError:

        return None


def parse_apt_timestamp(
    line: str,
) -> datetime | None:
    """
    Parse timestamps from APT history.log.

    Typical format:

        Start-Date: 2026-08-30  13:10:00

    or:

        End-Date: 2026-08-30  13:10:04
    """

    if not line:

        return None

    match = re.search(
        r"(?:Start-Date|End-Date):\s*"
        r"(\d{4}-\d{2}-\d{2})\s+"
        r"(\d{2}:\d{2}:\d{2})",
        line,
    )

    if not match:

        return None

    timestamp_text = (
        f"{match.group(1)} "
        f"{match.group(2)}"
    )

    try:

        parsed = datetime.strptime(
            timestamp_text,
            "%Y-%m-%d %H:%M:%S",
        )

        local_timezone = (
            datetime.now().astimezone().tzinfo
        )

        parsed = parsed.replace(
            tzinfo=local_timezone
        )

        return parsed.astimezone(
            timezone.utc
        )

    except ValueError:

        return None


def timestamp_in_window(
    timestamp: datetime | None,
    since: datetime,
    until: datetime,
) -> bool:
    """
    Return True when timestamp lies inside the investigation window.
    """

    if timestamp is None:

        return False

    timestamp = ensure_utc(timestamp)
    since = ensure_utc(since)
    until = ensure_utc(until)

    return since <= timestamp <= until


# ============================================================================
# BOOT / UPTIME INFORMATION
# ============================================================================

def get_boot_time() -> dict[str, Any]:
    """
    Determine when the current BOSS Linux system booted.

    Uses /proc/uptime.
    """

    try:

        uptime_text = (
            Path("/proc/uptime")
            .read_text(
                encoding="utf-8"
            )
            .split()[0]
        )

        uptime_seconds = float(
            uptime_text
        )

        boot_time = (
            utc_now()
            - timedelta(
                seconds=uptime_seconds
            )
        )

        return {
            "available": True,
            "boot_time": iso_timestamp(
                boot_time
            ),
            "uptime_seconds": round(
                uptime_seconds,
                2,
            ),
        }

    except (
        OSError,
        ValueError,
        IndexError,
    ) as exc:

        return {
            "available": False,
            "boot_time": None,
            "uptime_seconds": None,
            "error": str(exc),
        }


# ============================================================================
# PACKAGE NAME EXTRACTION
# ============================================================================

def extract_package_name_from_dpkg_line(
    line: str,
) -> str | None:
    """
    Extract the package name from a DPKG log entry.

    Example:

        2026-08-30 13:10:42 install linux-image-6.1.0-51-amd64:amd64 ...

    Returns:

        linux-image-6.1.0-51-amd64
    """

    parts = line.split()

    if len(parts) < 4:

        return None

    operation = parts[2]

    if operation not in {
        "install",
        "upgrade",
        "remove",
        "purge",
        "unpack",
        "configure",
        "half-installed",
        "half-configured",
    }:

        return None

    package = parts[3]

    # Remove architecture suffix.
    package = package.split(
        ":",
        1,
    )[0]

    return package.strip() or None


def extract_package_names(
    events: list[str],
) -> list[str]:
    """
    Extract unique package names from DPKG events.
    """

    packages: list[str] = []

    for line in events:

        package = extract_package_name_from_dpkg_line(
            line
        )

        if package and package not in packages:

            packages.append(package)

    return packages


# ============================================================================
# DPKG ACTIVITY
# ============================================================================

def get_recent_dpkg_activity(
    since: datetime,
    until: datetime | None = None,
) -> dict[str, Any]:
    """
    Inspect REAL /var/log/dpkg.log activity.

    IMPORTANT:

        Unlike the previous implementation, this function actually
        filters entries by the BootGuard event investigation window.

    This prevents old package activity from being incorrectly treated
    as evidence for a new /boot event.
    """

    if until is None:

        until = utc_now()

    since = ensure_utc(since)
    until = ensure_utc(until)

    result: dict[str, Any] = {

        "available": False,

        "activity_found": False,

        "events": [],

        "packages": [],

        "event_count": 0,

        "source": str(DPKG_LOG),

        "window": {
            "start": iso_timestamp(since),
            "end": iso_timestamp(until),
            "seconds": int(
                (until - since).total_seconds()
            ),
        },
    }

    if not DPKG_LOG.exists():

        result["error"] = (
            "dpkg_log_not_found"
        )

        return result

    try:

        lines = DPKG_LOG.read_text(
            encoding="utf-8",
            errors="replace",
        ).splitlines()

    except OSError as exc:

        result["error"] = str(exc)

        return result

    result["available"] = True

    relevant_operations = (
        " install ",
        " upgrade ",
        " remove ",
        " purge ",
        " unpack ",
        " configure ",
        " half-installed ",
        " half-configured ",
    )

    matched: list[str] = []

    # Read only the recent tail for efficiency.
    for line in lines[-MAX_LOG_LINES:]:

        if not any(
            operation in line
            for operation in relevant_operations
        ):

            continue

        timestamp = parse_dpkg_timestamp(
            line
        )

        # If timestamp cannot be parsed, do NOT treat the entry
        # as event-correlated evidence.
        if timestamp is None:

            continue

        if not timestamp_in_window(
            timestamp,
            since,
            until,
        ):

            continue

        matched.append(line)

    matched = matched[
        -MAX_PACKAGE_EVENTS:
    ]

    if matched:

        result["activity_found"] = True

        result["events"] = matched

        result["event_count"] = len(
            matched
        )

        result["packages"] = (
            extract_package_names(
                matched
            )
        )

    return result


# ============================================================================
# APT ACTIVITY
# ============================================================================

def get_recent_apt_activity(
    since: datetime,
    until: datetime | None = None,
) -> dict[str, Any]:
    """
    Inspect REAL APT history logs.

    IMPORTANT:

        APT history is filtered against the same event investigation
        window used for DPKG.
    """

    if until is None:

        until = utc_now()

    since = ensure_utc(since)
    until = ensure_utc(until)

    result: dict[str, Any] = {

        "available": False,

        "activity_found": False,

        "events": [],

        "event_count": 0,

        "sources": [],

        "window": {
            "start": iso_timestamp(since),
            "end": iso_timestamp(until),
            "seconds": int(
                (until - since).total_seconds()
            ),
        },
    }

    if not APT_HISTORY_DIR.exists():

        result["error"] = (
            "apt_log_directory_not_found"
        )

        return result

    history_files = sorted(
        APT_HISTORY_DIR.glob(
            "history.log*"
        )
    )

    if not history_files:

        result["error"] = (
            "apt_history_not_found"
        )

        return result

    result["available"] = True

    collected: list[str] = []

    # Keep track of the current APT transaction.
    current_transaction_timestamp: (
        datetime | None
    ) = None

    for history_file in history_files[-5:]:

        try:

            lines = history_file.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()

        except OSError:

            continue

        result["sources"].append(
            str(history_file)
        )

        for line in lines:

            # Start-Date gives the transaction start.
            if line.startswith(
                "Start-Date:"
            ):

                parsed = parse_apt_timestamp(
                    line
                )

                current_transaction_timestamp = (
                    parsed
                )

                continue

            # End-Date marks completion.
            if line.startswith(
                "End-Date:"
            ):

                parsed = parse_apt_timestamp(
                    line
                )

                # Prefer End-Date because it represents the actual
                # completion time of the APT transaction.
                transaction_timestamp = (
                    parsed
                    or current_transaction_timestamp
                )

                if timestamp_in_window(
                    transaction_timestamp,
                    since,
                    until,
                ):

                    collected.append(
                        line
                    )

                current_transaction_timestamp = None

                continue

            # Package operation lines are retained only when the
            # transaction Start-Date lies in the event window.
            if current_transaction_timestamp is None:

                continue

            if not timestamp_in_window(
                current_transaction_timestamp,
                since,
                until,
            ):

                continue

            if any(
                keyword in line
                for keyword in (
                    "Commandline:",
                    "Install:",
                    "Upgrade:",
                    "Remove:",
                    "Purge:",
                )
            ):

                collected.append(
                    line
                )

    collected = collected[
        -MAX_PACKAGE_EVENTS:
    ]

    if collected:

        result["activity_found"] = True

        result["events"] = collected

        result["event_count"] = len(
            collected
        )

    return result


# ============================================================================
# JOURNAL ACTIVITY
# ============================================================================

def get_recent_journal_activity(
    since: datetime | None = None,
    until: datetime | None = None,
    since_minutes: int = 10,
) -> dict[str, Any]:
    """
    Collect REAL journal messages.

    Preferred mode:
        provide since + until.

    Compatibility mode:
        if since/until are not supplied, inspect the recent
        since_minutes interval.

    This is important because event correlation must examine the
    journal around the actual BootGuard event, not simply around
    the current time.
    """

    if until is None:

        until = utc_now()

    if since is None:

        since = (
            until
            - timedelta(
                minutes=since_minutes
            )
        )

    since = ensure_utc(since)
    until = ensure_utc(until)

    result: dict[str, Any] = {

        "available": False,

        "activity_found": False,

        "events": [],

        "event_count": 0,

        "source": "journalctl",

        "window": {
            "start": iso_timestamp(since),
            "end": iso_timestamp(until),
            "seconds": int(
                (until - since).total_seconds()
            ),
        },
    }

    # journalctl understands ISO-8601 timestamps.
    command = [
        "journalctl",
        "--since",
        iso_timestamp(since),
        "--until",
        iso_timestamp(until),
        "--no-pager",
        "-o",
        "short-iso",
    ]

    command_result = run_command(
        command
    )

    if not command_result["success"]:

        result["error"] = (
            command_result["error"]
            or command_result["stderr"].strip()
        )

        return result

    result["available"] = True

    keywords = (
        "apt",
        "dpkg",
        "kernel",
        "initramfs",
        "initrd",
        "grub",
        "boot",
        "systemd",
        "update-initramfs",
        "linux-image",
        "linux-headers",
        "linux-modules",
    )

    matched: list[str] = []

    for line in command_result[
        "stdout"
    ].splitlines():

        lowered = line.lower()

        if any(
            keyword in lowered
            for keyword in keywords
        ):

            matched.append(line)

    matched = matched[
        -MAX_JOURNAL_EVENTS:
    ]

    if matched:

        result["activity_found"] = True

        result["events"] = matched

        result["event_count"] = len(
            matched
        )

    return result


# ============================================================================
# PACKAGE OWNERSHIP
# ============================================================================

def get_package_owner(
    path: str,
) -> dict[str, Any]:
    """
    Ask the REAL Debian package database whether a package owns a file.

    Example:

        /boot/vmlinuz-6.1.0-51-amd64

    or:

        /boot/config-6.1.0-51-amd64
    """

    result: dict[str, Any] = {

        "available": False,

        "owned": False,

        "package": None,

        "path": path,
    }

    command_result = run_command(
        [
            "dpkg-query",
            "-S",
            path,
        ]
    )

    if not command_result["success"]:

        result["error"] = (
            command_result["error"]
            or command_result["stderr"].strip()
        )

        return result

    result["available"] = True

    output = (
        command_result["stdout"].strip()
    )

    if not output:

        return result

    # dpkg-query can theoretically return multiple lines.
    # Use the first valid package ownership result.
    first_line = output.splitlines()[0]

    package_name = first_line.split(
        ":",
        1,
    )[0].strip()

    if package_name:

        result["owned"] = True

        result["package"] = package_name

    return result


# ============================================================================
# PACKAGE STATUS
# ============================================================================

def get_package_status(
    package_name: str | None,
) -> dict[str, Any]:
    """
    Get installed package status and version.
    """

    result: dict[str, Any] = {

        "available": False,

        "package": package_name,

        "status": None,

        "version": None,
    }

    if not package_name:

        result["error"] = (
            "package_name_not_provided"
        )

        return result

    command_result = run_command(
        [
            "dpkg-query",
            "-W",
            "-f=${Status}\n${Version}\n",
            package_name,
        ]
    )

    if not command_result["success"]:

        result["error"] = (
            command_result["error"]
            or command_result["stderr"].strip()
        )

        return result

    result["available"] = True

    lines = (
        command_result["stdout"]
        .splitlines()
    )

    if len(lines) >= 1:

        result["status"] = lines[0]

    if len(lines) >= 2:

        result["version"] = lines[1]

    return result


# ============================================================================
# BOOTGUARD SERVICE STATUS
# ============================================================================

def get_bootguard_service_context() -> dict[str, Any]:
    """
    Check whether bootguard.service is active.
    """

    result: dict[str, Any] = {

        "available": False,

        "service": "bootguard.service",

        "active": None,
    }

    command_result = run_command(
        [
            "systemctl",
            "is-active",
            "bootguard.service",
        ]
    )

    if command_result["success"]:

        result["available"] = True

        result["active"] = (
            command_result["stdout"].strip()
            == "active"
        )

        return result

    if (
        command_result["error"]
        == "command_not_found"
    ):

        result["error"] = (
            "systemctl_not_found"
        )

    else:

        # systemctl exists but service may not exist yet.
        result["available"] = True

        result["active"] = False

        result["error"] = (
            command_result["stderr"].strip()
        )

    return result


# ============================================================================
# MAIN CONTEXT COLLECTION
# ============================================================================

def collect_context(
    event_path: str | None = None,
    event_timestamp: datetime | None = None,
) -> dict[str, Any]:
    """
    Collect ALL available real system context around a BootGuard event.

    Parameters
    ----------
    event_path:
        Path affected by the BootGuard event.

    event_timestamp:
        Timestamp at which BootGuard detected the event.

    Returns
    -------
    dict
        Structured context object.
    """

    if event_timestamp is None:

        event_timestamp = utc_now()

    event_timestamp = ensure_utc(
        event_timestamp
    )

    # ------------------------------------------------------------------------
    # Investigation window
    # ------------------------------------------------------------------------

    since = (
        event_timestamp
        - timedelta(
            seconds=CONTEXT_WINDOW_SECONDS
        )
    )

    until = (
        event_timestamp
        + timedelta(
            seconds=CONTEXT_WINDOW_SECONDS
        )
    )

    # ------------------------------------------------------------------------
    # Basic system information
    # ------------------------------------------------------------------------

    try:

        system_info = {

            "hostname": os.uname().nodename,

            "kernel": os.uname().release,

            "machine": os.uname().machine,
        }

    except (AttributeError, OSError) as exc:

        system_info = {

            "hostname": None,

            "kernel": None,

            "machine": None,

            "error": str(exc),
        }

    # ------------------------------------------------------------------------
    # Collect context
    # ------------------------------------------------------------------------

    dpkg_context = (
        get_recent_dpkg_activity(
            since,
            until,
        )
    )

    apt_context = (
        get_recent_apt_activity(
            since,
            until,
        )
    )

    journal_context = (
        get_recent_journal_activity(
            since=since,
            until=until,
        )
    )

    context: dict[str, Any] = {

        "context_schema_version": 2,

        "collection_timestamp": iso_timestamp(),

        "event_timestamp": iso_timestamp(
            event_timestamp
        ),

        "event_path": event_path,

        "collection_window": {

            "start": iso_timestamp(
                since
            ),

            "end": iso_timestamp(
                until
            ),

            "seconds": CONTEXT_WINDOW_SECONDS,
        },

        "system": system_info,

        "boot": get_boot_time(),

        "dpkg": dpkg_context,

        "apt": apt_context,

        "journal": journal_context,

        "bootguard_service": (
            get_bootguard_service_context()
        ),
    }

    # ------------------------------------------------------------------------
    # Package ownership
    # ------------------------------------------------------------------------

    if event_path:

        package_owner = (
            get_package_owner(
                event_path
            )
        )

        context[
            "package_owner"
        ] = package_owner

        if package_owner.get(
            "owned"
        ):

            context[
                "package_status"
            ] = get_package_status(
                package_owner.get(
                    "package"
                )
            )

        else:

            context[
                "package_status"
            ] = {

                "available": package_owner.get(
                    "available",
                    False,
                ),

                "package": None,

                "status": None,

                "version": None,
            }

    else:

        context[
            "package_owner"
        ] = {

            "available": False,

            "owned": False,

            "package": None,
        }

        context[
            "package_status"
        ] = {

            "available": False,

            "package": None,

            "status": None,

            "version": None,
        }

    return context


def collect_contexts(events: Iterable[Any]) -> dict[str, Any]:
    """Collect independently timestamped context for each BootGuard event.

    A single "current" context is unsafe for historical analysis: package and
    journal activity must be correlated to the timestamp of the event that is
    being scored.  The returned envelope is deliberately serialisable and is
    understood by :mod:`feature_engine`.
    """

    by_event_id: dict[str, dict[str, Any]] = {}
    errors: dict[str, str] = {}

    for index, event in enumerate(events):
        event_id = str(getattr(event, "event_id", "") or index)
        try:
            by_event_id[event_id] = collect_context(
                event_path=getattr(event, "path", None),
                event_timestamp=getattr(event, "timestamp", None),
            )
        except Exception as exc:  # optional evidence must not stop analysis
            logger.warning("Context collection failed for event %s: %s", event_id, exc)
            errors[event_id] = str(exc)

    return {
        "context_schema_version": 1,
        "by_event_id": by_event_id,
        "collection_errors": errors,
    }


# ============================================================================
# CONTEXT SUMMARY
# ============================================================================

def summarize_context(
    context: dict[str, Any],
) -> dict[str, Any]:
    """
    Convert raw context into simple evidence indicators.

    This function does NOT classify the event.
    """

    dpkg = context.get(
        "dpkg",
        {},
    )

    apt = context.get(
        "apt",
        {},
    )

    journal = context.get(
        "journal",
        {},
    )

    package_owner = context.get(
        "package_owner",
        {},
    )

    package_status = context.get(
        "package_status",
        {},
    )

    return {

        "package_activity_found": bool(
            dpkg.get("activity_found")
            or apt.get("activity_found")
        ),

        "dpkg_activity_found": bool(
            dpkg.get("activity_found")
        ),

        "apt_activity_found": bool(
            apt.get("activity_found")
        ),

        "dpkg_event_count": int(
            dpkg.get("event_count", 0)
        ),

        "apt_event_count": int(
            apt.get("event_count", 0)
        ),

        "dpkg_packages": dpkg.get(
            "packages",
            [],
        ),

        "journal_activity_found": bool(
            journal.get("activity_found")
        ),

        "journal_event_count": int(
            journal.get("event_count", 0)
        ),

        "package_managed_file": bool(
            package_owner.get("owned")
        ),

        "package_name": package_owner.get(
            "package"
        ),

        "package_status": package_status.get(
            "status"
        ),

        "package_version": package_status.get(
            "version"
        ),

        "event_path": context.get(
            "event_path"
        ),

        "event_timestamp": context.get(
            "event_timestamp"
        ),

        "collection_window": context.get(
            "collection_window"
        ),

        "boot_time": (
            context
            .get("boot", {})
            .get("boot_time")
        ),

        "uptime_seconds": (
            context
            .get("boot", {})
            .get("uptime_seconds")
        ),
    }


# ============================================================================
# STANDALONE DIAGNOSTIC TEST
# ============================================================================

def main() -> None:
    """
    Standalone diagnostic mode.

    This does NOT modify the system.
    """

    print("=" * 70)

    print(
        "BootGuard System Context Collector"
    )

    print("=" * 70)

    print()

    print(
        "Collecting context for:"
    )

    print(
        "  /boot/vmlinuz-test"
    )

    print()

    context = collect_context(
        event_path="/boot/vmlinuz-test"
    )

    summary = summarize_context(
        context
    )

    print(
        "--- CONTEXT SUMMARY ---"
    )

    print(
        json.dumps(
            summary,
            indent=2,
        )
    )

    print()

    print(
        "--- FULL CONTEXT ---"
    )

    print(
        json.dumps(
            context,
            indent=2,
        )
    )


if __name__ == "__main__":

    main()
