"""Integrity scanner that compares current filesystem state against trusted baseline."""

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.core.integrity import extract_file_metadata, scan_directory


def compare_file_state(baseline_meta: Dict[str, Any], current_meta: Dict[str, Any]) -> Dict[str, Any]:
    """
    Compare baseline file metadata against current file metadata.
    Returns finding details including change category, content diff, and metadata diff.
    """
    path = baseline_meta["path"]
    status = current_meta.get("status")

    if status == "MISSING":
        return {
            "path": path,
            "category": "DELETED",
            "details": "File present in baseline was removed from disk",
            "expected_sha256": baseline_meta.get("sha256"),
            "observed_sha256": None,
            "metadata_diff": {}
        }

    if status == "UNREADABLE":
        return {
            "path": path,
            "category": "UNREADABLE",
            "details": f"File cannot be read: {current_meta.get('error')}",
            "expected_sha256": baseline_meta.get("sha256"),
            "observed_sha256": None,
            "metadata_diff": {}
        }

    # Extract all metadata attribute differences
    meta_diff: Dict[str, Any] = {}
    for key in ["mode", "permissions", "uid", "gid", "symlink_target"]:
        if baseline_meta.get(key) != current_meta.get(key):
            meta_diff[key] = {
                "expected": baseline_meta.get(key),
                "observed": current_meta.get(key)
            }

    expected_hash = baseline_meta.get("sha256")
    observed_hash = current_meta.get("sha256")

    # File type substitution (e.g. regular file replaced by a symlink): the content
    # the bootloader would load has changed even though no hash can be compared.
    expected_type = baseline_meta.get("type")
    observed_type = current_meta.get("type")
    if expected_type and observed_type and expected_type != observed_type:
        diff_payload = {"type": {"expected": expected_type, "observed": observed_type}}
        diff_payload.update(meta_diff)
        return {
            "path": path,
            "category": "MODIFIED",
            "details": f"File type substituted ({expected_type} -> {observed_type})",
            "expected_sha256": expected_hash,
            "observed_sha256": observed_hash,
            "metadata_diff": diff_payload
        }

    # Content hash comparison
    if expected_hash and observed_hash and expected_hash != observed_hash:
        diff_payload = {
            "size_change": current_meta.get("size", 0) - baseline_meta.get("size", 0)
        }
        diff_payload.update(meta_diff)  # Preserve permission/mode changes alongside hash diff
        return {
            "path": path,
            "category": "MODIFIED",
            "details": "Cryptographic content hash mismatch",
            "expected_sha256": expected_hash,
            "observed_sha256": observed_hash,
            "metadata_diff": diff_payload
        }

    # Metadata modification without content change
    if meta_diff:
        return {
            "path": path,
            "category": "METADATA_CHANGED",
            "details": "File metadata attributes modified (content unchanged)",
            "expected_sha256": expected_hash,
            "observed_sha256": observed_hash,
            "metadata_diff": meta_diff
        }

    return {
        "path": path,
        "category": "UNCHANGED",
        "details": "File content and metadata match baseline",
        "expected_sha256": expected_hash,
        "observed_sha256": observed_hash,
        "metadata_diff": {}
    }


def scan_against_baseline(
    baseline_payload: Dict[str, Any],
    detect_new_files: bool = True
) -> List[Dict[str, Any]]:
    """
    Perform a complete integrity scan comparing disk against baseline.
    Returns a structured list of findings.
    """
    baseline_files = baseline_payload.get("files", {})
    findings: List[Dict[str, Any]] = []
    scanned_paths = set()

    # Track directories to scan for new/unexpected files
    monitored_dirs = set()

    for path_str, base_meta in baseline_files.items():
        p = Path(path_str)
        current_meta = extract_file_metadata(p)
        scanned_paths.add(path_str)

        comparison = compare_file_state(base_meta, current_meta)
        comparison["timestamp"] = datetime.now(timezone.utc).isoformat()
        comparison["file_type"] = base_meta.get("type", "UNKNOWN")
        findings.append(comparison)

        if base_meta.get("type") == "DIRECTORY":
            monitored_dirs.add(p)

    # Check for new/unexpected files within monitored directories.
    # Walk each top-level monitored tree once (nested monitored dirs are covered by
    # their ancestor) and hash only paths that are not already in the baseline.
    if detect_new_files:
        top_dirs: List[Path] = []
        for d in sorted(monitored_dirs, key=lambda p: len(p.parts)):
            if not any(d == t or t in d.parents for t in top_dirs):
                top_dirs.append(d)
        seen = set()
        for m_dir in top_dirs:
            if not m_dir.exists():
                continue
            for current_root, dirs, files in os.walk(m_dir, topdown=True, followlinks=False):
                for name in dirs + files:
                    full = Path(current_root) / name
                    curr_path = str(full).replace("\\", "/")
                    if curr_path in scanned_paths or curr_path in seen:
                        continue
                    seen.add(curr_path)
                    curr_meta = extract_file_metadata(full)
                    findings.append({
                        "path": curr_path,
                        "category": "ADDED",
                        "details": "New file present on disk not found in baseline",
                        "expected_sha256": None,
                        "observed_sha256": curr_meta.get("sha256"),
                        "metadata_diff": {},
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "file_type": curr_meta.get("type", "UNKNOWN")
                    })

    return findings
