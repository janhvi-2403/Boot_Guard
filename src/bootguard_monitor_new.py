#!/usr/bin/env python3
"""
BootGuard Real-Time Monitor
============================
Monitors /boot using Linux inotify and verifies file integrity against
a trusted SHA-256 baseline on every detected filesystem event.

Security design:
  - Uses raw Linux inotify via ctypes (no third-party dependencies).
  - Recursively watches /boot and all subdirectories.
  - Dynamically adds watches for new subdirectories as they appear.
  - Cleans up stale watch descriptors when directories are deleted (IN_IGNORED).
  - Detects inotify queue overflow (IN_Q_OVERFLOW) and triggers full re-scan
    because events may have been lost.
  - inotify fd uses IN_CLOEXEC to prevent fd inheritance by child processes.
  - All events logged as JSONL with event_id (UUID) and schema_version.
  - All timestamps in UTC (ISO 8601).
  - Baseline schema validated on load — old flat-dict format is rejected clearly.
  - SHA-256 errors produce HASH_ERROR status rather than crashing the loop.
  - Log directory created at startup if absent.
  - Log write errors (PermissionError, ENOSPC) are caught and printed to stderr;
    the monitor continues so inotify events are not lost.

Documented limitations:
  - TOCTOU: a file may be swapped between path.exists() and sha256_file().
    This is inherent to userspace integrity monitoring with inotify.
  - SHA-256 alone is not a hardware-rooted trust anchor.
    IMA/EVM or TPM-backed measurements would provide stronger guarantees.
  - Inotify does not report which process triggered the event.
  - The monitor does not automatically remediate any findings.
"""

import ctypes
import ctypes.util
import hashlib
import json
import logging
import os
import struct
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from risk_engine_new import calculate_risk
from alerts import emit_alert
from storage import BASELINE_FILE, EVENT_LOG


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

BOOT_DIR = Path("/boot")
SCHEMA_VERSION = 2

# ---------------------------------------------------------------------------
# Logging (to stdout/stderr — systemd/journald compatible)
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("bootguard.monitor")

# ---------------------------------------------------------------------------
# Linux inotify constants
# ---------------------------------------------------------------------------

IN_MODIFY      = 0x00000002
IN_ATTRIB      = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM  = 0x00000040
IN_MOVED_TO    = 0x00000080
IN_CREATE      = 0x00000100
IN_DELETE      = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF   = 0x00000800
IN_Q_OVERFLOW  = 0x00004000   # kernel event queue overflowed — events lost
IN_IGNORED     = 0x00008000   # watch was removed (dir deleted or explicit rm_watch)
IN_ISDIR       = 0x40000000   # event subject is a directory
IN_CLOEXEC     = 0x00080000   # O_CLOEXEC on the inotify fd

EVENT_MASK = (
    IN_MODIFY
    | IN_ATTRIB
    | IN_CLOSE_WRITE
    | IN_MOVED_FROM
    | IN_MOVED_TO
    | IN_CREATE
    | IN_DELETE
    | IN_DELETE_SELF
    | IN_MOVE_SELF
)

# struct inotify_event { int wd; uint32_t mask; uint32_t cookie; uint32_t len; }
EVENT_STRUCT = struct.Struct("iIII")


# ---------------------------------------------------------------------------
# SHA-256
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str | None:
    """
    Calculate SHA-256 of a file.

    Returns hex digest on success, None on any I/O or permission failure.
    Reads in 1 MiB chunks to handle large initrd files safely.

    Note: TOCTOU limitation — the file may change between the caller's
    path.exists() check and this function completing. This is inherent to
    userspace integrity monitoring and cannot be eliminated without kernel
    support (e.g., IMA).
    """
    try:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except PermissionError as exc:
        logger.warning("Permission denied hashing %s: %s", path, exc)
        return None
    except OSError as exc:
        logger.warning("I/O error hashing %s: %s", path, exc)
        return None


# ---------------------------------------------------------------------------
# Baseline loading and validation
# ---------------------------------------------------------------------------

def load_baseline() -> dict:
    """
    Load and validate the trusted BootGuard baseline.

    Validates:
      - File exists and is valid JSON.
      - Top-level 'files' key is present (schema_version >= 1 format).
      - 'files' is a dict.

    Raises:
        FileNotFoundError: baseline not created yet.
        ValueError: baseline is malformed or uses old flat-dict format.
        json.JSONDecodeError: baseline file is not valid JSON.
    """
    if not BASELINE_FILE.exists():
        raise FileNotFoundError(
            f"Baseline not found: {BASELINE_FILE}\n"
            "Run: sudo python3 boot_baseline_new.py"
        )

    with BASELINE_FILE.open("r", encoding="utf-8") as fh:
        try:
            baseline = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Baseline file is not valid JSON: {BASELINE_FILE}\n"
                f"Detail: {exc}\n"
                "Restore from a known-good backup or regenerate the baseline."
            ) from exc

    if not isinstance(baseline, dict):
        raise ValueError(
            f"Baseline root must be a JSON object, got: {type(baseline).__name__}"
        )

    # Detect the old flat-dict format (no 'files' key, paths are top-level keys)
    if "files" not in baseline:
        raise ValueError(
            "Baseline uses old flat-dict format (no 'files' key).\n"
            "This format is incompatible with the current monitor.\n"
            "Regenerate the baseline: sudo python3 boot_baseline_new.py"
        )

    if not isinstance(baseline["files"], dict):
        raise ValueError(
            f"Baseline 'files' must be a JSON object, "
            f"got: {type(baseline['files']).__name__}"
        )

    schema_ver = baseline.get("schema_version", 1)
    if schema_ver not in {2, 3}:
        raise ValueError(f"Unsupported baseline schema version: {schema_ver}. Regenerate the baseline.")
    logger.info(
        "Baseline loaded: schema_version=%s, %d protected files, hostname=%s",
        schema_ver,
        len(baseline["files"]),
        baseline.get("hostname", "unknown"),
    )

    return baseline


def verify_baseline_self_hash(baseline: dict) -> bool:
    """
    Verify the baseline's self-integrity hash.

    Returns True if the hash matches or if no self-hash is present
    (older baselines). Logs a CRITICAL warning on mismatch.

    This is a tamper-detection aid, not a trust root. See module docstring.
    """
    stored = baseline.get("baseline_integrity_sha256", "")
    if not stored:
        logger.warning(
            "Baseline has no self-hash (baseline_integrity_sha256). "
            "Tamper detection unavailable. Regenerate baseline to enable."
        )
        return True  # Old baseline — don't block startup

    content = {k: v for k, v in baseline.items() if k != "baseline_integrity_sha256"}
    serialized = json.dumps(content, sort_keys=True)
    computed = hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    if computed != stored:
        logger.critical(
            "BASELINE INTEGRITY CHECK FAILED!\n"
            "  Expected : %s\n"
            "  Computed : %s\n"
            "  Baseline : %s\n"
            "The baseline may have been tampered with. "
            "Do NOT trust integrity results until the baseline is verified.",
            stored, computed, BASELINE_FILE,
        )
        return False

    logger.info("Baseline self-hash verified OK.")
    return True


def protected_paths(baseline: dict) -> set[str]:
    """Return the set of absolute path strings protected by the baseline."""
    return set(baseline["files"].keys())


# ---------------------------------------------------------------------------
# Integrity verification
# ---------------------------------------------------------------------------

def verify_file(path: Path, baseline: dict) -> dict:
    """
    Compare the current file against the trusted baseline.

    Returns a result dict with keys:
      status: UNCHANGED | MODIFIED | MISSING | UNTRACKED | HASH_ERROR
      path: absolute path string
      expected_sha256: (if tracked)
      actual_sha256: (if readable)
      is_symlink: (if applicable)
    """
    path_string = str(path)
    expected = baseline["files"].get(path_string)

    # --- Symlink detection ---
    # If the path is now a symlink where a regular file is expected,
    # this is suspicious regardless of hash outcome.
    if path.exists() and path.is_symlink():
        try:
            target = str(path.resolve())
        except OSError:
            target = "UNRESOLVABLE"
        logger.warning(
            "SYMLINK detected at %s -> %s. "
            "Baseline may have expected a regular file here.",
            path_string, target,
        )
        # Fall through — hash the symlink target and classify normally,
        # but include symlink info in the result for the analyst.
        result_extra = {"is_symlink": True, "symlink_target": target}
    else:
        result_extra = {}

    # --- Not in baseline ---
    if expected is None:
        return {"status": "UNTRACKED", "path": path_string, **result_extra}

    # --- Protected file disappeared ---
    if not path.exists():
        return {
            "status": "MISSING",
            "path": path_string,
            "expected_sha256": expected.get("sha256"),
            **result_extra,
        }

    # --- Hash the file ---
    actual_hash = sha256_file(path)

    if actual_hash is None:
        # SHA-256 failed — permission denied or I/O error
        return {
            "status": "HASH_ERROR",
            "path": path_string,
            "expected_sha256": expected.get("sha256"),
            "actual_sha256": None,
            **result_extra,
        }

    expected_hash = expected.get("sha256")

    if expected_hash is None:
        # Baseline record has no sha256 (e.g. HASH_ERROR at baseline creation time)
        status = "HASH_ERROR"
    elif actual_hash == expected_hash:
        status = "UNCHANGED"
    else:
        status = "MODIFIED"

    return {
        "status": status,
        "path": path_string,
        "expected_sha256": expected_hash,
        "actual_sha256": actual_hash,
        **result_extra,
    }


# ---------------------------------------------------------------------------
# Full re-scan (triggered on IN_Q_OVERFLOW)
# ---------------------------------------------------------------------------

def full_rescan(baseline: dict, protected: set[str]) -> list[dict]:
    """
    Perform a full scan of all protected files.

    Called when IN_Q_OVERFLOW is detected — events were lost, so we must
    recheck all protected files to detect any missed changes.

    Returns list of results for non-UNCHANGED files.
    """
    logger.warning(
        "IN_Q_OVERFLOW detected — inotify event queue overflowed. "
        "Events may have been lost. Performing full baseline re-scan."
    )
    findings = []
    for path_str in protected:
        path = Path(path_str)
        result = verify_file(path, baseline)
        risk = calculate_risk(result)
        result["risk"] = risk
        if result["status"] != "UNCHANGED":
            findings.append(result)
            log_security_event("OVERFLOW_RESCAN", ["OVERFLOW"], result)
    logger.warning("Full re-scan complete. Non-UNCHANGED findings: %d", len(findings))
    return findings


# ---------------------------------------------------------------------------
# inotify event name decoder
# ---------------------------------------------------------------------------

def decode_event_names(mask: int) -> list[str]:
    """Convert a Linux inotify event mask to a list of human-readable names."""
    names = []
    if mask & IN_CREATE:      names.append("CREATE")
    if mask & IN_MODIFY:      names.append("MODIFY")
    if mask & IN_CLOSE_WRITE: names.append("CLOSE_WRITE")
    if mask & IN_ATTRIB:      names.append("ATTRIB")
    if mask & IN_MOVED_FROM:  names.append("MOVED_FROM")
    if mask & IN_MOVED_TO:    names.append("MOVED_TO")
    if mask & IN_DELETE:      names.append("DELETE")
    if mask & IN_DELETE_SELF: names.append("DELETE_SELF")
    if mask & IN_MOVE_SELF:   names.append("MOVE_SELF")
    if mask & IN_Q_OVERFLOW:  names.append("Q_OVERFLOW")
    if mask & IN_IGNORED:     names.append("IGNORED")
    return names


# ---------------------------------------------------------------------------
# inotify watch management
# ---------------------------------------------------------------------------

def add_watch(
    libc: ctypes.CDLL,
    fd: int,
    directory: Path,
    watch_descriptors: dict[int, Path],
) -> None:
    """
    Add an inotify watch for a single directory.

    Logs errno if inotify_add_watch fails rather than silently ignoring.
    """
    wd = libc.inotify_add_watch(
        fd,
        str(directory).encode(),
        EVENT_MASK,
    )

    if wd < 0:
        err = ctypes.get_errno()
        logger.warning(
            "inotify_add_watch failed for %s: errno=%d (%s)",
            directory, err, os.strerror(err),
        )
        return

    watch_descriptors[wd] = directory


def add_recursive_watches(
    libc: ctypes.CDLL,
    fd: int,
    root: Path,
    watch_descriptors: dict[int, Path],
) -> None:
    """Watch root and all existing subdirectories recursively."""
    add_watch(libc, fd, root, watch_descriptors)

    for entry in root.rglob("*"):
        if entry.is_dir():
            add_watch(libc, fd, entry, watch_descriptors)


# ---------------------------------------------------------------------------
# Security event logging
# ---------------------------------------------------------------------------

def log_security_event(
    event_type: str,
    event_names_list: list[str],
    result: dict,
) -> None:
    """
    Persist a BootGuard security event as a single JSON line (JSONL).

    Schema version 2 fields:
      schema_version, event_id, timestamp, event_type, events,
      path, integrity_status, expected_sha256, actual_sha256,
      risk, risk_score, reason, source, result (full)

    Append-only write. Flushes immediately after each event.

    Error handling:
      PermissionError and OSError (e.g. ENOSPC) are caught and reported
      to stderr. The monitor continues — losing a log entry is less bad
      than crashing and losing all future monitoring.
    """
    risk_dict = result.get("risk", {}) if isinstance(result.get("risk"), dict) else {}

    event = {
        "schema_version": SCHEMA_VERSION,
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "events": event_names_list,
        "path": result.get("path", ""),
        "integrity_status": result.get("status", ""),
        "expected_sha256": result.get("expected_sha256"),
        "actual_sha256": result.get("actual_sha256"),
        "risk": risk_dict.get("risk", ""),
        "risk_score": risk_dict.get("score", 0),
        "reason": risk_dict.get("reason", ""),
        "source": "bootguard_monitor",
        "result": result,
    }

    try:
        with EVENT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")
            fh.flush()
        emit_alert(event)
    except PermissionError as exc:
        print(
            f"[SECURITY WARNING] Cannot write event log {EVENT_LOG}: {exc}",
            file=sys.stderr,
        )
    except OSError as exc:
        # Covers ENOSPC (disk full), EIO, and other I/O failures
        print(
            f"[SECURITY WARNING] Event log write failed {EVENT_LOG}: {exc}",
            file=sys.stderr,
        )


# ---------------------------------------------------------------------------
# Risk application
# ---------------------------------------------------------------------------

def apply_risk(result: dict, event_names_list: list[str]) -> dict:
    """
    Run the deterministic risk engine and attach the result.

    Integrity verification (SHA-256 comparison) remains the source of truth.
    The risk engine determines human-readable severity level.
    """
    risk = calculate_risk(result, event_names_list)
    result["risk"] = risk
    return result


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def print_result(result: dict) -> None:
    """Print a structured BootGuard integrity result as formatted JSON."""
    print(json.dumps(result, indent=2))


# ---------------------------------------------------------------------------
# Main event loop
# ---------------------------------------------------------------------------

def main() -> None:

    # ------------------------------------------------------------------
    # Ensure log directory exists
    # ------------------------------------------------------------------
    try:
        EVENT_LOG.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.warning("Cannot create log directory %s: %s", EVENT_LOG.parent, exc)

    # ------------------------------------------------------------------
    # Load and validate baseline
    # ------------------------------------------------------------------
    try:
        baseline = load_baseline()
    except FileNotFoundError as exc:
        logger.critical("%s", exc)
        sys.exit(1)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.critical("Baseline load failed: %s", exc)
        sys.exit(1)

    # Check baseline self-hash (warning only — does not block startup)
    baseline_ok = verify_baseline_self_hash(baseline)
    if not baseline_ok:
        logger.critical(
            "Baseline self-hash FAILED. Continuing, but results may be unreliable. "
            "Investigate baseline integrity before trusting findings."
        )

    protected = protected_paths(baseline)

    print("=" * 60)
    print("        BootGuard Real-Time Monitor")
    print("=" * 60)
    print(f"  Monitoring : {BOOT_DIR}")
    print(f"  Baseline   : {BASELINE_FILE}")
    print(f"  Event Log  : {EVENT_LOG}")
    print(f"  Protected  : {len(protected)} files")
    print(f"  Schema     : v{SCHEMA_VERSION}")
    if not baseline_ok:
        print("  [CRITICAL] BASELINE SELF-HASH MISMATCH — see logs")
    print()

    # ------------------------------------------------------------------
    # Load Linux libc
    # ------------------------------------------------------------------
    lib_name = ctypes.util.find_library("c")
    if lib_name is None:
        logger.critical("Cannot find libc — inotify unavailable.")
        sys.exit(1)

    libc = ctypes.CDLL(lib_name, use_errno=True)

    # ------------------------------------------------------------------
    # Create inotify instance with IN_CLOEXEC
    # IN_CLOEXEC prevents the fd from being inherited by any child process.
    # ------------------------------------------------------------------
    inotify_fd = libc.inotify_init1(IN_CLOEXEC)

    if inotify_fd < 0:
        err = ctypes.get_errno()
        logger.critical("inotify_init1 failed: errno=%d (%s)", err, os.strerror(err))
        sys.exit(1)

    # ------------------------------------------------------------------
    # Watch /boot recursively
    # ------------------------------------------------------------------
    watch_descriptors: dict[int, Path] = {}

    add_recursive_watches(libc, inotify_fd, BOOT_DIR, watch_descriptors)

    if not watch_descriptors:
        logger.critical(
            "Could not establish any /boot filesystem watches. "
            "Is /boot mounted and accessible?"
        )
        os.close(inotify_fd)
        sys.exit(1)

    print(f"[OK] Watching {len(watch_descriptors)} directories")
    print("[OK] Real-time monitoring active")
    print("[OK] Persistent security logging active (JSONL)")
    print("[OK] Risk engine active (deterministic)")
    print("[OK] Waiting for /boot events...\n")

    # ------------------------------------------------------------------
    # Event loop
    # ------------------------------------------------------------------
    try:
        while True:
            try:
                data = os.read(inotify_fd, 64 * 1024)
            except OSError as exc:
                logger.error("inotify read error: %s — restarting read.", exc)
                continue

            offset = 0

            while offset < len(data):

                # Ensure a complete event header is available
                if offset + EVENT_STRUCT.size > len(data):
                    break

                wd, mask, cookie, name_length = EVENT_STRUCT.unpack_from(data, offset)
                offset += EVENT_STRUCT.size

                raw_name = data[offset: offset + name_length]
                offset += name_length

                # ----------------------------------------------------------
                # IN_Q_OVERFLOW — events were lost
                # ----------------------------------------------------------
                if mask & IN_Q_OVERFLOW:
                    logger.critical(
                        "IN_Q_OVERFLOW: inotify event queue overflowed. "
                        "Filesystem events were lost. Triggering full re-scan."
                    )
                    overflow_result = {
                        "status": "OVERFLOW",
                        "path": str(BOOT_DIR),
                        "message": "inotify queue overflow — events lost",
                    }
                    overflow_result = apply_risk(
                        {"status": "UNTRACKED", "path": str(BOOT_DIR)},
                        ["Q_OVERFLOW"],
                    )
                    log_security_event("OVERFLOW", ["Q_OVERFLOW"], overflow_result)
                    full_rescan(baseline, protected)
                    continue

                # ----------------------------------------------------------
                # IN_IGNORED — watch descriptor was removed (dir deleted)
                # ----------------------------------------------------------
                if mask & IN_IGNORED:
                    removed_dir = watch_descriptors.pop(wd, None)
                    if removed_dir:
                        logger.info(
                            "Watch removed for deleted/unmounted directory: %s",
                            removed_dir,
                        )
                    continue

                # ----------------------------------------------------------
                # Decode filename from the event
                # ----------------------------------------------------------
                name = raw_name.split(b"\0", 1)[0].decode("utf-8", errors="replace")

                if not name:
                    # Event on the watched directory itself (no filename)
                    continue

                parent_dir = watch_descriptors.get(wd, BOOT_DIR)
                path = parent_dir / name
                current_events = decode_event_names(mask)

                print("=" * 60)
                print(f"EVENT : {', '.join(current_events)}")
                print(f"PATH  : {path}")

                # ----------------------------------------------------------
                # New directory created
                # ----------------------------------------------------------
                if mask & IN_CREATE and (mask & IN_ISDIR or path.is_dir()):
                    logger.info("New directory detected: %s — adding watch.", path)
                    add_recursive_watches(libc, inotify_fd, path, watch_descriptors)

                    result = {
                        "status": "UNTRACKED",
                        "path": str(path),
                        "object_type": "DIRECTORY",
                    }
                    result = apply_risk(result, current_events)
                    print_result(result)
                    log_security_event("FILESYSTEM_EVENT", current_events, result)
                    print()
                    continue

                # ----------------------------------------------------------
                # File exists — verify integrity
                # ----------------------------------------------------------
                if path.exists() and path.is_file():
                    result = verify_file(path, baseline)
                    result = apply_risk(result, current_events)
                    print_result(result)
                    log_security_event("INTEGRITY_CHECK", current_events, result)

                # ----------------------------------------------------------
                # Protected file disappeared
                # ----------------------------------------------------------
                elif str(path) in protected:
                    result = verify_file(path, baseline)
                    result = apply_risk(result, current_events)
                    print_result(result)
                    log_security_event("INTEGRITY_CHECK", current_events, result)

                # ----------------------------------------------------------
                # Unknown / untracked file or directory event
                # ----------------------------------------------------------
                else:
                    result = {
                        "status": "UNTRACKED",
                        "path": str(path),
                    }
                    result = apply_risk(result, current_events)
                    print_result(result)
                    log_security_event("FILESYSTEM_EVENT", current_events, result)

                print()

    except KeyboardInterrupt:
        print()
        print("[STOP] BootGuard monitor stopped by user.")

    finally:
        os.close(inotify_fd)
        logger.info("inotify fd closed.")


if __name__ == "__main__":
    main()
