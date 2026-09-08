#!/usr/bin/env python3
"""
BootGuard Boot Baseline Creator
================================
Creates a cryptographic baseline of protected /boot files.

Security properties:
  - Atomic write via temp file + os.replace() — no partial-write corruption
  - Baseline self-hash (baseline_integrity_sha256) for tamper detection
  - Symlink detection — symlinks are flagged, not silently followed
  - SHA-256 errors produce explicit HASH_ERROR records, not silent failures
  - All timestamps in UTC (ISO 8601)

Limitations (documented):
  - The baseline_integrity_sha256 is a detection aid, not a trust root.
    An attacker with root can regenerate it. Use filesystem-level protection
    (chmod 444 / chattr +i) after baseline creation for stronger protection.
  - SHA-256 alone is not an immutable trust root. IMA/EVM or TPM-backed
    measurements are required for hardware-rooted trust (not available on
    this BOSS VM — KVM, no TPM).
  - TOCTOU: files may change between stat() and sha256 read. This is
    inherent to userspace integrity monitoring.
"""

import hashlib
import argparse
import json
import logging
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from storage import BASELINE_DIR, BASELINE_FILE, LOG_DIR

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

BOOT_DIR = Path("/boot")
SCHEMA_VERSION = 3

# ---------------------------------------------------------------------------
# Protected file patterns (relative to BOOT_DIR)
# ---------------------------------------------------------------------------

PROTECTED_PATTERNS = [
    "vmlinuz-*",
    "initrd.img-*",
    "System.map-*",
    "config-*",
]

PROTECTED_FILES = [
    BOOT_DIR / "grub" / "grub.cfg",
]

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("bootguard.baseline")


# ---------------------------------------------------------------------------
# SHA-256
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str | None:
    """
    Calculate SHA-256 of a regular file.

    Returns:
        Hex digest string on success.
        None on any I/O or permission error (error is logged).

    Note: Reads 1 MiB chunks to handle large initrd files without OOM.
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


def sha256_string(data: str) -> str:
    """SHA-256 of a UTF-8 string — used for baseline self-hash."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------

def discover_boot_files() -> list[Path]:
    """
    Discover protected boot files via glob patterns and explicit paths.

    Excludes symlinks (flagged separately) and non-files.
    """
    candidates: set[Path] = set()

    for pattern in PROTECTED_PATTERNS:
        candidates.update(BOOT_DIR.glob(pattern))

    candidates.update(PROTECTED_FILES)

    return sorted(p for p in candidates if p.is_file() or p.is_symlink())


# ---------------------------------------------------------------------------
# Metadata collection
# ---------------------------------------------------------------------------

def collect_metadata(path: Path) -> dict:
    """
    Collect file metadata and SHA-256.

    Handles:
      - Symlinks: flagged, target recorded, hash attempted on target.
      - Permission errors: sha256 recorded as None, status as HASH_ERROR.
      - Missing files: should not occur here (caller filters), but handled.
    """
    try:
        # Use lstat to detect symlinks without following them
        lstat = path.lstat()
    except OSError as exc:
        logger.warning("Cannot stat %s: %s", path, exc)
        return {
            "path": str(path),
            "status": "STAT_ERROR",
            "error": str(exc),
        }

    is_symlink = path.is_symlink()

    if is_symlink:
        try:
            target = str(path.resolve())
        except OSError:
            target = "UNRESOLVABLE"

        logger.warning(
            "SYMLINK detected at %s -> %s. "
            "Baseline will record symlink target. "
            "Verify this is expected.",
            path, target,
        )

    stat = path.stat() if not is_symlink else lstat
    sha256 = sha256_file(path)

    record: dict = {
        "path": str(path),
        "sha256": sha256,
        "size": stat.st_size,
        "mode": oct(stat.st_mode & 0o7777),
        "uid": stat.st_uid,
        "gid": stat.st_gid,
        "mtime": stat.st_mtime,
        "is_symlink": is_symlink,
    }

    if is_symlink:
        record["symlink_target"] = target

    if sha256 is None:
        record["status"] = "HASH_ERROR"
    else:
        record["status"] = "OK"

    return record


# ---------------------------------------------------------------------------
# Baseline I/O
# ---------------------------------------------------------------------------

def write_baseline_atomic(baseline: dict, dest: Path) -> None:
    """
    Write the baseline JSON to a temp file then atomically replace dest.

    This guarantees the baseline is never left in a partially-written state
    if the process is killed mid-write (e.g., power loss, SIGKILL).

    The temp file is created in the same directory as dest to ensure
    os.replace() is an atomic rename on the same filesystem.
    """
    dest.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(
        dir=dest.parent,
        prefix=".bootguard_baseline_",
        suffix=".tmp",
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            # Serialize without self-hash first, then compute and inject
            json.dump(baseline, fh, indent=2)
        # os.replace is atomic on Linux (same filesystem)
        os.replace(tmp_path, dest)
    except Exception:
        # Clean up temp file on any failure
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def compute_self_hash(baseline: dict) -> str:
    """
    Compute a SHA-256 hash of the serialized baseline content.

    This is a tamper-detection aid. It allows an external process to verify
    the baseline file has not been modified since creation.

    LIMITATION: This is NOT a cryptographic trust root. An attacker with
    root access can regenerate this hash after modifying the baseline.
    For stronger protection, use chattr +i after baseline creation.
    """
    # Exclude the self-hash field itself when computing
    content = {k: v for k, v in baseline.items() if k != "baseline_integrity_sha256"}
    serialized = json.dumps(content, sort_keys=True)
    return sha256_string(serialized)


def migrate_legacy_baseline(source: Path, dest: Path = BASELINE_FILE) -> Path:
    """Explicitly migrate the retired flat baseline format.

    Migration is intentionally opt-in: records without sufficient hash data are
    rejected, and administrators can instead regenerate from a known-good boot
    state.  Migrated metadata is marked as legacy rather than invented.
    """
    with source.open(encoding="utf-8") as handle:
        legacy = json.load(handle)
    if not isinstance(legacy, dict) or "files" in legacy:
        raise ValueError("Expected the retired flat baseline format (path keys, no 'files' key).")
    records = {}
    for path, record in legacy.items():
        if not isinstance(path, str) or not path.startswith("/boot/") or not isinstance(record, dict) or not record.get("sha256"):
            raise ValueError(f"Legacy record cannot be safely migrated: {path!r}")
        records[path] = {"path": path, "sha256": record["sha256"], "size": record.get("size"),
                         "mode": None, "uid": None, "gid": None, "mtime": None,
                         "is_symlink": False, "status": "MIGRATED_LEGACY"}
    baseline = {"schema_version": SCHEMA_VERSION, "artifact_type": "bootguard_baseline",
                "format_version": 1, "created_at": datetime.now(timezone.utc).isoformat(),
                "hostname": os.uname().nodename, "kernel": os.uname().release, "files": records,
                "migration": {"source": str(source), "metadata": "legacy metadata was unavailable"},
                "baseline_integrity_sha256": ""}
    baseline["baseline_integrity_sha256"] = compute_self_hash(baseline)
    write_baseline_atomic(baseline, dest)
    return dest


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="Create or explicitly migrate a BootGuard baseline.")
    parser.add_argument("--migrate-legacy", type=Path, metavar="PATH", help="Explicitly migrate a retired flat baseline")
    args = parser.parse_args()
    if args.migrate_legacy:
        target = migrate_legacy_baseline(args.migrate_legacy)
        print(f"Migrated legacy baseline to {target}. Regenerate from a known-good state when possible.")
        return
    files = discover_boot_files()

    if not files:
        logger.error(
            "No protected boot files found under %s. "
            "Is /boot mounted?",
            BOOT_DIR,
        )
        sys.exit(1)

    # Ensure data directories exist
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    records: dict[str, dict] = {}
    errors: list[str] = []

    for path in files:
        logger.info("[SCAN] %s", path)
        meta = collect_metadata(path)
        records[str(path)] = meta
        if meta.get("status") in ("HASH_ERROR", "STAT_ERROR"):
            errors.append(str(path))

    baseline: dict = {
        "schema_version": SCHEMA_VERSION,
        "artifact_type": "bootguard_baseline",
        "format_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "hostname": os.uname().nodename,
        "kernel": os.uname().release,
        "files": records,
        # Self-hash populated below
        "baseline_integrity_sha256": "",
    }

    # Compute and inject self-hash
    baseline["baseline_integrity_sha256"] = compute_self_hash(baseline)

    write_baseline_atomic(baseline, BASELINE_FILE)

    print()
    print("=" * 60)
    print("        BootGuard Baseline Created")
    print("=" * 60)
    print(f"  Schema version : {SCHEMA_VERSION}")
    print(f"  Baseline file  : {BASELINE_FILE}")
    print(f"  Protected files: {len(records)}")
    print(f"  Created at     : {baseline['created_at']}")
    print(f"  Hostname       : {baseline['hostname']}")
    print(f"  Kernel         : {baseline['kernel']}")
    print(f"  Self-hash      : {baseline['baseline_integrity_sha256'][:16]}...")

    if errors:
        print()
        print(f"  [WARNING] {len(errors)} file(s) could not be hashed:")
        for e in errors:
            print(f"    {e}")
        print(
            "  These files are in the baseline with status=HASH_ERROR."
        )

    print()
    print(
        "  SECURITY NOTE: Protect this baseline after creation:\n"
        f"    sudo chmod 444 {BASELINE_FILE}\n"
        f"    sudo chattr +i {BASELINE_FILE}   # immutable flag"
    )
    print("=" * 60)


if __name__ == "__main__":
    main()
