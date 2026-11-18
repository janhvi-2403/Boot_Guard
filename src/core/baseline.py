"""Deterministic, authenticated baseline creation and verification subsystem."""

import hmac
import hashlib
import json
import os
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.core.integrity import scan_directory, extract_file_metadata

SCHEMA_VERSION = "1.0.0"
MIN_KEY_SIZE_BYTES = 32


def canonicalize_json(data: Any) -> bytes:
    """
    Serialize data according to RFC 8785 canonical JSON:
    - UTF-8 encoding
    - Keys sorted lexicographically
    - Minimal separators without whitespace
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def generate_baseline_key(key_path: Path) -> Tuple[Optional[bytes], Optional[str]]:
    """
    Generate and save a cryptographically secure 256-bit HMAC key.
    Enforces strict 0600 file permissions on POSIX systems.
    Refuses to overwrite an existing key silently.
    """
    key_path = Path(key_path)
    if key_path.exists():
        return None, f"Key already exists at {key_path}. Will not overwrite without explicit deletion."

    key = secrets.token_bytes(MIN_KEY_SIZE_BYTES)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Write atomically via temp file with safe permissions
    tmp_path = key_path.with_suffix(f".tmp.{secrets.token_hex(4)}")
    try:
        # Use O_CREAT | O_EXCL with 0600 mode on POSIX
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        fd = os.open(tmp_path, flags, 0o600)
        try:
            with open(fd, "wb", closefd=False) as f:
                f.write(key)
                f.flush()
                os.fsync(f.fileno())
        finally:
            os.close(fd)

        # Enforce 0600 chmod if on POSIX
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)

        os.replace(tmp_path, key_path)
        return key, None
    except OSError as e:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        return None, f"Failed to generate key safely: {e}"


def load_baseline_key(key_path: Path, enforce_permissions: bool = True) -> Tuple[Optional[bytes], Optional[str]]:
    """
    Safely load HMAC signing key from key_path.
    Verifies:
    1. Key file exists.
    2. Not a symlink (prevent redirection attacks).
    3. Safe file permissions (no group or world permissions on POSIX).
    4. Minimum key length (>= 32 bytes).
    """
    key_path = Path(key_path)
    if not key_path.exists():
        return None, f"Key file not found at {key_path}"

    try:
        # Check for symlink
        if key_path.is_symlink():
            return None, f"Security violation: Key file at {key_path} is a symlink"

        st = os.stat(key_path)

        # Verify POSIX permissions: mode must not allow group/other read/write
        if os.name == "posix" and enforce_permissions:
            if st.st_mode & 0o077:
                return None, f"Insecure key permissions ({oct(st.st_mode)}): must be 0600 or 0400"

        with open(key_path, "rb") as f:
            key_data = f.read()

        if len(key_data) < MIN_KEY_SIZE_BYTES:
            return None, f"Key at {key_path} is truncated ({len(key_data)} bytes < {MIN_KEY_SIZE_BYTES} required)"

        return key_data, None
    except OSError as e:
        return None, f"Failed to read key at {key_path}: {e}"


def sign_baseline_payload(payload_bytes: bytes, key: bytes) -> str:
    """Calculate HMAC-SHA256 signature for a canonical JSON payload."""
    return hmac.new(key, payload_bytes, hashlib.sha256).hexdigest()


def verify_baseline_signature(payload_bytes: bytes, key: bytes, expected_signature: str) -> bool:
    """Constant-time verification of HMAC-SHA256 baseline signature."""
    calculated = sign_baseline_payload(payload_bytes, key)
    return hmac.compare_digest(calculated, expected_signature)


def build_baseline_record(
    target_paths: List[Path],
    operator: str = "root",
    notes: str = "Baseline initialization"
) -> Dict[str, Any]:
    """
    Inventory targeted paths and build a deterministic, versioned baseline record.
    """
    inventory: Dict[str, Dict[str, Any]] = {}

    for path in target_paths:
        p = Path(path)
        if not p.exists():
            continue
        if p.is_dir():
            dir_inventory = scan_directory(p)
            inventory.update(dir_inventory)
        else:
            meta = extract_file_metadata(p)
            inventory[meta["path"]] = meta

    now_iso = datetime.now(timezone.utc).isoformat()

    record = {
        "version": SCHEMA_VERSION,
        "created_at": now_iso,
        "operator": operator,
        "notes": notes,
        "file_count": len(inventory),
        "files": inventory
    }
    return record


def save_signed_baseline(
    baseline_record: Dict[str, Any],
    output_path: Path,
    key_path: Path
) -> Tuple[bool, Optional[str]]:
    """
    Signs and atomically writes the baseline record and signature.
    Does NOT silently auto-create keys; requires a valid pre-existing key.
    """
    key, key_err = load_baseline_key(key_path)
    if not key:
        return False, f"Cannot sign baseline: {key_err}"

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Compute signature over canonical payload
    payload_bytes = canonicalize_json(baseline_record)
    sig = sign_baseline_payload(payload_bytes, key)

    envelope = {
        "schema_version": SCHEMA_VERSION,
        "signature_algorithm": "HMAC-SHA256",
        "signature": sig,
        "payload": baseline_record
    }

    envelope_bytes = canonicalize_json(envelope)

    # Atomic write with fsync
    tmp_path = output_path.with_suffix(f".tmp.{secrets.token_hex(4)}")
    try:
        with open(tmp_path, "wb") as f:
            f.write(envelope_bytes)
            f.flush()
            os.fsync(f.fileno())
        if os.name == "posix":
            try:
                os.chmod(tmp_path, 0o644)
            except OSError:
                pass
        os.replace(tmp_path, output_path)
        return True, None
    except OSError as e:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        return False, f"Failed to save baseline: {e}"


def load_and_verify_baseline(
    baseline_path: Path,
    key_path: Path
) -> Tuple[Optional[Dict[str, Any]], str, Optional[str]]:
    """
    Loads baseline envelope, validates schema, and verifies HMAC signature.
    Returns (payload, verification_status, error_message).
    Verification statuses: "VALID", "INVALID_SIGNATURE", "KEY_MISSING", "MALFORMED".
    """
    baseline_path = Path(baseline_path)
    if not baseline_path.exists():
        return None, "MALFORMED", f"Baseline file not found: {baseline_path}"

    try:
        with open(baseline_path, "rb") as f:
            raw_bytes = f.read()
        envelope = json.loads(raw_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as e:
        return None, "MALFORMED", f"Failed to parse baseline envelope: {e}"

    if not isinstance(envelope, dict):
        return None, "MALFORMED", "Baseline content must be a JSON object"

    required_keys = {"schema_version", "signature_algorithm", "signature", "payload"}
    if not required_keys.issubset(envelope.keys()):
        return None, "MALFORMED", f"Baseline envelope missing required keys: {required_keys - set(envelope.keys())}"

    payload = envelope["payload"]
    sig = envelope["signature"]

    key, key_err = load_baseline_key(key_path)
    if not key:
        return payload, "KEY_MISSING", f"Key error ({key_err}); baseline loaded unauthenticated"

    # Verify signature over canonical payload
    payload_bytes = canonicalize_json(payload)
    if not verify_baseline_signature(payload_bytes, key, sig):
        return payload, "INVALID_SIGNATURE", "HMAC-SHA256 signature mismatch! Baseline may have been tampered with."

    return payload, "VALID", None
