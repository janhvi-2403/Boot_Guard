"""
Automated Remediation, Quarantine, and Cryptographic Recovery Engine for BootGuard.

Provides safe administrative actions:
1. Quarantine: Isolates untracked or trojaned binaries to a restricted directory with 0000 permissions.
2. Rollback: Restores corrupted/tampered files from a trusted cryptographic backup cache.
3. Integrity Verification: Verifies restored file SHA-256 against baseline before reinstating.
"""

from __future__ import annotations

import logging
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from src.core.integrity import calculate_sha256

logger = logging.getLogger("bootguard.remediation")

DEFAULT_QUARANTINE_DIR = Path("/var/lib/bootguard/quarantine")
DEFAULT_BACKUP_CACHE_DIR = Path("/var/lib/bootguard/backup_cache")


class RemediationEngine:
    """Safely remediates filesystem compromises without damaging bootability."""

    def __init__(self, quarantine_dir: Path = DEFAULT_QUARANTINE_DIR, backup_dir: Path = DEFAULT_BACKUP_CACHE_DIR):
        self.quarantine_dir = Path(quarantine_dir)
        self.backup_dir = Path(backup_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def backup_baseline_asset(self, source_path: Path) -> Tuple[bool, Optional[str]]:
        """Cache a trusted file to secure backup storage during baseline creation."""
        src = Path(source_path)
        if not src.is_file():
            return False, f"Source asset {src} does not exist or is not a regular file."

        safe_name = src.name
        dst = self.backup_dir / safe_name

        try:
            shutil.copy2(src, dst)
            # Make backup read-only to prevent tampering
            if os.name == "posix":
                os.chmod(dst, 0o400)
            return True, str(dst)
        except OSError as e:
            return False, f"Failed to cache backup: {e}"

    def quarantine_file(self, target_path: Path, reason: str = "Unauthorized modification") -> Dict[str, Any]:
        """
        Move a malicious or untracked file to quarantine and strip execution permissions.
        """
        target = Path(target_path)
        if not target.exists():
            return {"status": "FAILED", "error": f"Target file {target} does not exist"}

        timestamp_suffix = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        quarantine_name = f"{target.name}.quarantined_{timestamp_suffix}"
        dest_path = self.quarantine_dir / quarantine_name

        try:
            # Move file out of /boot
            shutil.move(str(target), str(dest_path))

            # Strip permissions: 0000 (no read, no write, no exec)
            if os.name == "posix":
                os.chmod(dest_path, 0o000)

            # Write remediation metadata audit sidecar
            meta_file = dest_path.with_suffix(".json")
            meta_record = {
                "original_path": str(target),
                "quarantined_at": datetime.now(timezone.utc).isoformat(),
                "reason": reason,
                "quarantine_file": str(dest_path)
            }
            meta_file.write_text(str(meta_record), encoding="utf-8")

            return {
                "status": "SUCCESS",
                "action": "QUARANTINED",
                "original_path": str(target),
                "quarantined_path": str(dest_path),
                "reason": reason
            }
        except OSError as e:
            logger.error(f"Failed to quarantine {target}: {e}")
            return {"status": "FAILED", "error": str(e)}

    def rollback_file(self, target_path: Path, expected_sha256: str) -> Dict[str, Any]:
        """
        Safely restore a tampered file from backup cache, verifying SHA-256 before restoring.
        """
        target = Path(target_path)
        backup_candidate = self.backup_dir / target.name

        if not backup_candidate.is_file():
            return {
                "status": "FAILED",
                "error": f"No clean backup available in cache for {target.name}"
            }

        # Verify hash of backup before restoring
        backup_hash, err = calculate_sha256(backup_candidate)
        if backup_hash != expected_sha256:
            return {
                "status": "FAILED",
                "error": f"Backup integrity mismatch: expected {expected_sha256[:16]}, got {str(backup_hash)[:16]}"
            }

        try:
            # First quarantine current bad state if it exists
            if target.exists():
                self.quarantine_file(target, reason="Automated rollback replacement")

            # Restore from clean backup
            shutil.copy2(backup_candidate, target)
            if os.name == "posix":
                os.chmod(target, 0o644)

            # Re-verify restored target on disk
            final_hash, _ = calculate_sha256(target)
            if final_hash != expected_sha256:
                return {"status": "FAILED", "error": "Re-verification failed after rollback"}

            return {
                "status": "SUCCESS",
                "action": "RESTORED",
                "target_path": str(target),
                "restored_sha256": final_hash
            }
        except OSError as e:
            return {"status": "FAILED", "error": str(e)}
