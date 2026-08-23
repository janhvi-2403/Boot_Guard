#!/usr/bin/env python3
"""
BootGuard Phase 1 Unit Tests
==============================
Tests for boot_baseline_new.py, bootguard_monitor_new.py, risk_engine_new.py.

Rules:
  - NEVER modifies real /boot or /var/lib/bootguard.
  - All file operations use tempfile.TemporaryDirectory().
  - Tests are self-contained and deterministic.
  - Tests verify security behavior, not just syntax.

Run with:
  python3 -m pytest src/tests/test_phase1.py -v
  OR
  python3 src/tests/test_phase1.py
"""

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# ---------------------------------------------------------------------------
# Path setup — allow imports from src/
# ---------------------------------------------------------------------------

SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from risk_engine_new import calculate_risk


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_temp_file(tmpdir: Path, name: str, content: bytes = b"test content") -> Path:
    p = tmpdir / name
    p.write_bytes(content)
    return p


def make_baseline(files_dict: dict, tmpdir: Path) -> tuple[dict, Path]:
    """Create a v2-format baseline JSON in a temp directory."""
    baseline = {
        "schema_version": 2,
        "format_version": 1,
        "created_at": "2026-08-24T00:00:00+00:00",
        "hostname": "test-host",
        "kernel": "6.1.0-test",
        "baseline_integrity_sha256": "",
        "files": files_dict,
    }
    # Compute self-hash
    content = {k: v for k, v in baseline.items() if k != "baseline_integrity_sha256"}
    serialized = json.dumps(content, sort_keys=True)
    baseline["baseline_integrity_sha256"] = hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()

    baseline_path = tmpdir / "boot_baseline.json"
    baseline_path.write_text(json.dumps(baseline, indent=2), encoding="utf-8")
    return baseline, baseline_path


# ---------------------------------------------------------------------------
# Risk Engine Tests
# ---------------------------------------------------------------------------

class TestRiskEngine(unittest.TestCase):

    def test_modified_grub_is_critical(self):
        result = calculate_risk({"status": "MODIFIED", "path": "/boot/grub/grub.cfg"})
        self.assertEqual(result["risk"], "CRITICAL")
        self.assertEqual(result["score"], 100)

    def test_modified_vmlinuz_is_critical(self):
        result = calculate_risk({"status": "MODIFIED", "path": "/boot/vmlinuz-6.1.0-51-amd64"})
        self.assertEqual(result["risk"], "CRITICAL")
        self.assertGreaterEqual(result["score"], 90)

    def test_modified_initrd_is_critical(self):
        result = calculate_risk({"status": "MODIFIED", "path": "/boot/initrd.img-6.1.0-51-amd64"})
        self.assertEqual(result["risk"], "CRITICAL")

    def test_modified_system_map_is_high(self):
        result = calculate_risk({"status": "MODIFIED", "path": "/boot/System.map-6.1.0-51-amd64"})
        self.assertEqual(result["risk"], "HIGH")
        self.assertEqual(result["score"], 75)

    def test_modified_config_is_medium(self):
        result = calculate_risk({"status": "MODIFIED", "path": "/boot/config-6.1.0-51-amd64"})
        self.assertEqual(result["risk"], "MEDIUM")
        self.assertEqual(result["score"], 60)

    def test_missing_grub_is_critical(self):
        result = calculate_risk({"status": "MISSING", "path": "/boot/grub/grub.cfg"})
        self.assertEqual(result["risk"], "CRITICAL")
        self.assertEqual(result["score"], 100)

    def test_missing_vmlinuz_is_critical(self):
        result = calculate_risk({"status": "MISSING", "path": "/boot/vmlinuz-6.1.0-51-amd64"})
        self.assertEqual(result["risk"], "CRITICAL")
        self.assertEqual(result["score"], 95)

    def test_missing_generic_protected_is_high(self):
        result = calculate_risk({"status": "MISSING", "path": "/boot/some-protected-file"})
        self.assertEqual(result["risk"], "HIGH")
        self.assertEqual(result["score"], 80)

    def test_untracked_is_medium(self):
        result = calculate_risk({"status": "UNTRACKED", "path": "/boot/suspicious-file"})
        self.assertEqual(result["risk"], "MEDIUM")
        self.assertEqual(result["score"], 50)

    def test_unchanged_is_low(self):
        result = calculate_risk({"status": "UNCHANGED", "path": "/boot/vmlinuz-6.1.0-51-amd64"})
        self.assertEqual(result["risk"], "LOW")
        self.assertEqual(result["score"], 0)

    def test_hash_error_critical_path_is_critical(self):
        result = calculate_risk({"status": "HASH_ERROR", "path": "/boot/grub/grub.cfg"})
        self.assertEqual(result["risk"], "CRITICAL")

    def test_hash_error_generic_is_high(self):
        result = calculate_risk({"status": "HASH_ERROR", "path": "/boot/grubenv"})
        self.assertEqual(result["risk"], "HIGH")
        self.assertEqual(result["score"], 70)

    def test_unknown_status_returns_unknown(self):
        result = calculate_risk({"status": "BOGUS_STATUS", "path": "/boot/foo"})
        self.assertEqual(result["risk"], "UNKNOWN")

    def test_missing_path_does_not_crash(self):
        result = calculate_risk({"status": "MODIFIED"})
        self.assertIn("risk", result)

    def test_deterministic_same_input_same_output(self):
        inp = {"status": "MODIFIED", "path": "/boot/vmlinuz-6.1.0-51-amd64"}
        r1 = calculate_risk(inp)
        r2 = calculate_risk(inp)
        self.assertEqual(r1, r2)


# ---------------------------------------------------------------------------
# Baseline Creator Tests (using temp directories, no real /boot access)
# ---------------------------------------------------------------------------

class TestBaselineCreator(unittest.TestCase):

    def test_sha256_file_correct(self):
        """sha256_file returns correct hex digest."""
        import boot_baseline_new as bl
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "testfile"
            content = b"BootGuard test data 12345"
            p.write_bytes(content)
            result = bl.sha256_file(p)
            expected = hashlib.sha256(content).hexdigest()
            self.assertEqual(result, expected)

    def test_sha256_file_missing_returns_none(self):
        """sha256_file returns None for non-existent file."""
        import boot_baseline_new as bl
        result = bl.sha256_file(Path("/nonexistent/path/to/file"))
        self.assertIsNone(result)

    def test_atomic_write_produces_valid_json(self):
        """write_baseline_atomic produces readable valid JSON."""
        import boot_baseline_new as bl
        with tempfile.TemporaryDirectory() as tmpdir:
            dest = Path(tmpdir) / "baseline.json"
            data = {"schema_version": 2, "files": {}, "test": True}
            bl.write_baseline_atomic(data, dest)
            self.assertTrue(dest.exists())
            loaded = json.loads(dest.read_text())
            self.assertEqual(loaded["schema_version"], 2)
            self.assertTrue(loaded["test"])

    def test_compute_self_hash_is_deterministic(self):
        """compute_self_hash returns same value for same input."""
        import boot_baseline_new as bl
        baseline = {"schema_version": 2, "files": {"/boot/foo": {"sha256": "abc"}}}
        h1 = bl.compute_self_hash(baseline)
        h2 = bl.compute_self_hash(baseline)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)  # SHA-256 hex = 64 chars

    def test_compute_self_hash_changes_on_modification(self):
        """compute_self_hash detects change in content."""
        import boot_baseline_new as bl
        b1 = {"schema_version": 2, "files": {"/boot/foo": {"sha256": "abc"}}}
        b2 = {"schema_version": 2, "files": {"/boot/foo": {"sha256": "DIFFERENT"}}}
        self.assertNotEqual(bl.compute_self_hash(b1), bl.compute_self_hash(b2))

    def test_symlink_detected(self):
        """collect_metadata detects symlinks and returns is_symlink=True."""
        import boot_baseline_new as bl
        with tempfile.TemporaryDirectory() as tmpdir:
            real_file = Path(tmpdir) / "real.txt"
            real_file.write_bytes(b"real content")
            symlink = Path(tmpdir) / "link.txt"
            try:
                symlink.symlink_to(real_file)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks not supported on this platform")
            meta = bl.collect_metadata(symlink)
            self.assertTrue(meta.get("is_symlink"))

    def test_collect_metadata_permission_error_returns_stat_error(self):
        """collect_metadata handles unreadable files gracefully."""
        import boot_baseline_new as bl
        with tempfile.TemporaryDirectory() as tmpdir:
            f = Path(tmpdir) / "unreadable.txt"
            f.write_bytes(b"secret")
            # Make unreadable (skip on Windows)
            try:
                os.chmod(f, 0o000)
                meta = bl.collect_metadata(f)
                # Should have status HASH_ERROR or STAT_ERROR, not crash
                self.assertIn(meta.get("status"), ("HASH_ERROR", "STAT_ERROR", "OK"))
            except (PermissionError, OSError):
                pass  # On some systems chmod 000 still allows root reads
            finally:
                try:
                    os.chmod(f, 0o644)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Monitor: load_baseline and verify_file Tests
# ---------------------------------------------------------------------------

class TestMonitorLoadBaseline(unittest.TestCase):

    def test_load_valid_baseline(self):
        """load_baseline accepts a valid v2 baseline."""
        from bootguard_monitor_new import load_baseline
        with tempfile.TemporaryDirectory() as tmpdir:
            _, bl_path = make_baseline(
                {"/boot/vmlinuz-6.1.0": {"sha256": "abc123", "size": 100, "status": "OK"}},
                Path(tmpdir),
            )
            with patch("bootguard_monitor_new.BASELINE_FILE", bl_path):
                baseline = load_baseline()
                self.assertIn("files", baseline)
                self.assertIn("/boot/vmlinuz-6.1.0", baseline["files"])

    def test_load_missing_baseline_raises_file_not_found(self):
        """load_baseline raises FileNotFoundError if baseline missing."""
        from bootguard_monitor_new import load_baseline
        with patch("bootguard_monitor_new.BASELINE_FILE", Path("/nonexistent/baseline.json")):
            with self.assertRaises(FileNotFoundError):
                load_baseline()

    def test_load_malformed_baseline_raises_value_error(self):
        """load_baseline raises ValueError for malformed JSON."""
        from bootguard_monitor_new import load_baseline
        with tempfile.TemporaryDirectory() as tmpdir:
            bl_path = Path(tmpdir) / "bad_baseline.json"
            bl_path.write_text("NOT VALID JSON }{", encoding="utf-8")
            with patch("bootguard_monitor_new.BASELINE_FILE", bl_path):
                with self.assertRaises(ValueError):
                    load_baseline()

    def test_load_old_flat_dict_format_raises_value_error(self):
        """load_baseline rejects old flat-dict format (no 'files' key)."""
        from bootguard_monitor_new import load_baseline
        with tempfile.TemporaryDirectory() as tmpdir:
            bl_path = Path(tmpdir) / "old_baseline.json"
            old_format = {
                "/boot/vmlinuz-6.1.0": {"sha256": "abc123", "size": 100}
            }
            bl_path.write_text(json.dumps(old_format), encoding="utf-8")
            with patch("bootguard_monitor_new.BASELINE_FILE", bl_path):
                with self.assertRaises(ValueError) as ctx:
                    load_baseline()
                self.assertIn("files", str(ctx.exception))


class TestMonitorVerifyFile(unittest.TestCase):

    def _make_baseline_with_file(self, tmpdir: Path, path_str: str, content: bytes) -> dict:
        h = sha256(content)
        _, baseline = make_baseline(
            {path_str: {"sha256": h, "size": len(content), "status": "OK"}},
            tmpdir,
        )
        with baseline.open() as fh:
            return json.load(fh)

    def test_unchanged_file(self):
        """verify_file returns UNCHANGED when hash matches baseline."""
        from bootguard_monitor_new import verify_file
        with tempfile.TemporaryDirectory() as tmpdir:
            content = b"kernel binary data"
            p = Path(tmpdir) / "vmlinuz-test"
            p.write_bytes(content)
            baseline = self._make_baseline_with_file(Path(tmpdir), str(p), content)
            result = verify_file(p, baseline)
            self.assertEqual(result["status"], "UNCHANGED")
            self.assertEqual(result["expected_sha256"], sha256(content))
            self.assertEqual(result["actual_sha256"], sha256(content))

    def test_modified_file(self):
        """verify_file returns MODIFIED when hash differs from baseline."""
        from bootguard_monitor_new import verify_file
        with tempfile.TemporaryDirectory() as tmpdir:
            original = b"original kernel"
            p = Path(tmpdir) / "vmlinuz-test"
            p.write_bytes(original)
            baseline = self._make_baseline_with_file(Path(tmpdir), str(p), original)
            # Modify the file
            p.write_bytes(b"TAMPERED kernel binary!!!")
            result = verify_file(p, baseline)
            self.assertEqual(result["status"], "MODIFIED")
            self.assertNotEqual(result["expected_sha256"], result["actual_sha256"])

    def test_missing_file(self):
        """verify_file returns MISSING when protected file is deleted."""
        from bootguard_monitor_new import verify_file
        with tempfile.TemporaryDirectory() as tmpdir:
            content = b"original kernel"
            p = Path(tmpdir) / "vmlinuz-test"
            p.write_bytes(content)
            baseline = self._make_baseline_with_file(Path(tmpdir), str(p), content)
            # Delete the file
            p.unlink()
            result = verify_file(p, baseline)
            self.assertEqual(result["status"], "MISSING")
            self.assertEqual(result["expected_sha256"], sha256(content))

    def test_untracked_file(self):
        """verify_file returns UNTRACKED for a file not in the baseline."""
        from bootguard_monitor_new import verify_file
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "suspicious_new_file"
            p.write_bytes(b"unknown content")
            baseline = self._make_baseline_with_file(
                Path(tmpdir), str(tmpdir) + "/other_file", b"other"
            )
            result = verify_file(p, baseline)
            self.assertEqual(result["status"], "UNTRACKED")

    def test_hash_error_on_unreadable_file(self):
        """verify_file returns HASH_ERROR when file cannot be read."""
        from bootguard_monitor_new import verify_file
        with tempfile.TemporaryDirectory() as tmpdir:
            content = b"original kernel"
            p = Path(tmpdir) / "vmlinuz-test"
            p.write_bytes(content)
            baseline = self._make_baseline_with_file(Path(tmpdir), str(p), content)
            # Make unreadable
            try:
                os.chmod(p, 0o000)
                result = verify_file(p, baseline)
                # Either HASH_ERROR or UNCHANGED (if root can always read)
                self.assertIn(result["status"], ("HASH_ERROR", "UNCHANGED"))
            except (PermissionError, OSError):
                self.skipTest("Cannot test permission error on this platform")
            finally:
                try:
                    os.chmod(p, 0o644)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Monitor: verify_baseline_self_hash Tests
# ---------------------------------------------------------------------------

class TestBaselineSelfHash(unittest.TestCase):

    def test_valid_self_hash_returns_true(self):
        """verify_baseline_self_hash returns True for unmodified baseline."""
        from bootguard_monitor_new import verify_baseline_self_hash
        with tempfile.TemporaryDirectory() as tmpdir:
            baseline_dict, _ = make_baseline(
                {"/boot/test": {"sha256": "abc", "size": 3}},
                Path(tmpdir),
            )
            self.assertTrue(verify_baseline_self_hash(baseline_dict))

    def test_tampered_baseline_returns_false(self):
        """verify_baseline_self_hash returns False after content modification."""
        from bootguard_monitor_new import verify_baseline_self_hash
        with tempfile.TemporaryDirectory() as tmpdir:
            baseline_dict, _ = make_baseline(
                {"/boot/test": {"sha256": "abc", "size": 3}},
                Path(tmpdir),
            )
            # Tamper with content after hash was computed
            baseline_dict["files"]["/boot/ATTACKER_FILE"] = {"sha256": "evil", "size": 0}
            self.assertFalse(verify_baseline_self_hash(baseline_dict))

    def test_missing_self_hash_returns_true_with_warning(self):
        """verify_baseline_self_hash accepts baseline without self-hash (old format)."""
        from bootguard_monitor_new import verify_baseline_self_hash
        baseline = {"schema_version": 1, "files": {}}
        # No baseline_integrity_sha256 key
        result = verify_baseline_self_hash(baseline)
        self.assertTrue(result)


# ---------------------------------------------------------------------------
# Event Decoder Tests
# ---------------------------------------------------------------------------

class TestEventDecoder(unittest.TestCase):

    def test_modify_mask_decoded(self):
        from bootguard_monitor_new import IN_MODIFY, IN_CLOSE_WRITE, decode_event_names
        mask = IN_MODIFY | IN_CLOSE_WRITE
        names = decode_event_names(mask)
        self.assertIn("MODIFY", names)
        self.assertIn("CLOSE_WRITE", names)

    def test_delete_mask_decoded(self):
        from bootguard_monitor_new import IN_DELETE, decode_event_names
        names = decode_event_names(IN_DELETE)
        self.assertIn("DELETE", names)

    def test_create_mask_decoded(self):
        from bootguard_monitor_new import IN_CREATE, decode_event_names
        names = decode_event_names(IN_CREATE)
        self.assertIn("CREATE", names)

    def test_overflow_mask_decoded(self):
        from bootguard_monitor_new import IN_Q_OVERFLOW, decode_event_names
        names = decode_event_names(IN_Q_OVERFLOW)
        self.assertIn("Q_OVERFLOW", names)

    def test_ignored_mask_decoded(self):
        from bootguard_monitor_new import IN_IGNORED, decode_event_names
        names = decode_event_names(IN_IGNORED)
        self.assertIn("IGNORED", names)

    def test_empty_mask_returns_empty(self):
        from bootguard_monitor_new import decode_event_names
        self.assertEqual(decode_event_names(0), [])


# ---------------------------------------------------------------------------
# Log security event Tests
# ---------------------------------------------------------------------------

class TestLogSecurityEvent(unittest.TestCase):

    def test_event_written_as_valid_jsonl(self):
        """log_security_event writes a valid JSON line."""
        from bootguard_monitor_new import log_security_event
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "events.jsonl"
            with patch("bootguard_monitor_new.EVENT_LOG", log_path):
                result = {
                    "status": "MODIFIED",
                    "path": "/boot/vmlinuz-test",
                    "risk": {"risk": "CRITICAL", "score": 95, "reason": "test"},
                }
                log_security_event("INTEGRITY_CHECK", ["MODIFY"], result)

            lines = log_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)

            event = json.loads(lines[0])
            self.assertEqual(event["schema_version"], 2)
            self.assertIn("event_id", event)
            self.assertIn("timestamp", event)
            self.assertEqual(event["event_type"], "INTEGRITY_CHECK")
            self.assertEqual(event["path"], "/boot/vmlinuz-test")

    def test_multiple_events_append_correctly(self):
        """log_security_event appends (does not overwrite) to JSONL."""
        from bootguard_monitor_new import log_security_event
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "events.jsonl"
            with patch("bootguard_monitor_new.EVENT_LOG", log_path):
                for i in range(5):
                    result = {"status": "UNCHANGED", "path": f"/boot/file-{i}", "risk": {}}
                    log_security_event("INTEGRITY_CHECK", ["MODIFY"], result)

            lines = log_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 5)
            # Every line is valid JSON
            for line in lines:
                event = json.loads(line)
                self.assertIn("event_id", event)

    def test_log_write_to_readonly_dir_does_not_crash(self):
        """log_security_event does not crash when log dir is unwriteable."""
        from bootguard_monitor_new import log_security_event
        # Point to a non-existent path — should handle gracefully
        with patch("bootguard_monitor_new.EVENT_LOG", Path("/nonexistent/dir/events.jsonl")):
            # Should not raise — exception is caught internally
            try:
                log_security_event("INTEGRITY_CHECK", [], {"status": "UNCHANGED", "path": "/boot/x", "risk": {}})
            except Exception as exc:
                self.fail(f"log_security_event raised unexpectedly: {exc}")


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    unittest.main(verbosity=2)
