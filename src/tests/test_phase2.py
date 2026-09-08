#!/usr/bin/env python3
"""
BootGuard Phase 2 Unit Tests
==============================
Tests for event_loader.py, feature_engine.py, profile_engine.py,
anomaly_detector.py, explainability.py, report_generator.py.

Rules:
  - NEVER modifies real /boot or /var/lib/bootguard.
  - All file operations use tempfile.TemporaryDirectory().
  - Synthetic events used ONLY inside tests (never in production).
  - All tests are self-contained and deterministic.

Run with:
  python3 -m pytest src/tests/test_phase2.py -v
  OR
  python3 src/tests/test_phase2.py
"""

import hashlib
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------

SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from event_loader import SecurityEvent, _normalise, _parse_timestamp, load_events
from feature_engine import (
    AggregateFeatures,
    classify_component,
    compute_aggregate,
    extract_features_with_context,
    extract_single_event_features,
    is_protected,
)


# ---------------------------------------------------------------------------
# Synthetic event factory (tests only — never used in production code)
# ---------------------------------------------------------------------------

def _now() -> datetime:
    return datetime.now(timezone.utc)


def make_event(
    path: str = "/boot/vmlinuz-6.1.0-51-amd64",
    status: str = "UNCHANGED",
    risk: str = "LOW",
    risk_score: int = 0,
    events: list = None,
    timestamp: datetime = None,
    event_id: str = None,
) -> SecurityEvent:
    """
    Create a synthetic SecurityEvent for testing purposes ONLY.
    This function must NEVER be called from production code.
    """
    import uuid
    return SecurityEvent(
        schema_version=2,
        event_id=event_id or str(uuid.uuid4()),
        timestamp=timestamp or _now(),
        event_type="INTEGRITY_CHECK",
        source="test",
        events=events or ["MODIFY"],
        path=path,
        integrity_status=status,
        expected_sha256="a" * 64,
        actual_sha256=("b" * 64 if status == "MODIFIED" else "a" * 64),
        risk=risk,
        risk_score=risk_score,
        reason="test reason",
        raw={},
    )


# ---------------------------------------------------------------------------
# Event Loader Tests
# ---------------------------------------------------------------------------

class TestEventLoader(unittest.TestCase):

    def _write_jsonl(self, tmpdir: Path, lines: list) -> Path:
        p = tmpdir / "events.jsonl"
        with p.open("w", encoding="utf-8") as fh:
            for line in lines:
                fh.write(json.dumps(line) + "\n")
        return p

    def test_load_valid_v2_events(self):
        """load_events successfully loads v2-format events."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = self._write_jsonl(Path(tmpdir), [
                {
                    "schema_version": 2,
                    "event_id": "test-uuid-1",
                    "timestamp": "2026-08-24T01:00:00+00:00",
                    "event_type": "INTEGRITY_CHECK",
                    "source": "bootguard_monitor",
                    "events": ["MODIFY"],
                    "path": "/boot/vmlinuz-6.1.0-51-amd64",
                    "integrity_status": "MODIFIED",
                    "risk": "CRITICAL",
                    "risk_score": 95,
                    "reason": "test",
                    "result": {},
                }
            ])
            events, malformed = load_events(log_path)
            self.assertEqual(len(events), 1)
            self.assertEqual(malformed, 0)
            self.assertEqual(events[0].integrity_status, "MODIFIED")
            self.assertEqual(events[0].risk, "CRITICAL")

    def test_load_valid_v1_events(self):
        """load_events handles v1 (old) format events."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = self._write_jsonl(Path(tmpdir), [
                {
                    "timestamp": "2026-08-24T01:00:00+00:00",
                    "event_type": "INTEGRITY_CHECK",
                    "events": ["MODIFY"],
                    "result": {
                        "status": "MODIFIED",
                        "path": "/boot/grub/grub.cfg",
                        "risk": {"risk": "CRITICAL", "score": 100, "reason": "GRUB changed"},
                    }
                }
            ])
            events, malformed = load_events(log_path)
            self.assertEqual(len(events), 1)
            self.assertEqual(malformed, 0)
            self.assertEqual(events[0].integrity_status, "MODIFIED")
            self.assertEqual(events[0].risk, "CRITICAL")
            self.assertEqual(events[0].path, "/boot/grub/grub.cfg")

    def test_malformed_lines_counted_not_crashed(self):
        """load_events skips malformed JSON lines and counts them."""
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "events.jsonl"
            p.write_text(
                '{"schema_version": 2, "timestamp": "2026-08-24T01:00:00+00:00", "event_type": "T", "events": [], "result": {}}\n'
                'NOT VALID JSON }{{\n'
                '{"schema_version": 2, "timestamp": "2026-08-24T01:01:00+00:00", "event_type": "T", "events": [], "result": {}}\n',
                encoding="utf-8",
            )
            events, malformed = load_events(p)
            self.assertEqual(len(events), 2)
            self.assertEqual(malformed, 1)

    def test_missing_log_returns_empty(self):
        """load_events returns empty list for non-existent log."""
        events, malformed = load_events(Path("/nonexistent/events.jsonl"))
        self.assertEqual(events, [])
        self.assertEqual(malformed, 0)

    def test_empty_log_returns_empty(self):
        """load_events handles empty file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "events.jsonl"
            p.write_text("", encoding="utf-8")
            events, malformed = load_events(p)
            self.assertEqual(events, [])
            self.assertEqual(malformed, 0)

    def test_time_range_filter_since(self):
        """load_events filters events before 'since' datetime."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = self._write_jsonl(Path(tmpdir), [
                {"timestamp": "2026-08-24T01:00:00+00:00", "event_type": "T", "events": [], "result": {}},
                {"timestamp": "2026-08-24T03:00:00+00:00", "event_type": "T", "events": [], "result": {}},
            ])
            since = datetime(2026, 8, 24, 2, 0, 0, tzinfo=timezone.utc)
            events, _ = load_events(log_path, since=since)
            self.assertEqual(len(events), 1)
            self.assertGreaterEqual(events[0].timestamp, since)

    def test_parse_timestamp_utc(self):
        """_parse_timestamp handles ISO 8601 with timezone."""
        ts = _parse_timestamp("2026-08-24T01:00:00+00:00")
        self.assertEqual(ts.year, 2026)
        self.assertEqual(ts.hour, 1)
        self.assertIsNotNone(ts.tzinfo)

    def test_parse_timestamp_invalid_returns_epoch(self):
        """_parse_timestamp returns epoch for unparseable strings."""
        ts = _parse_timestamp("not-a-timestamp")
        self.assertEqual(ts.year, 1970)


class TestSystemContext(unittest.TestCase):

    def test_collect_contexts_uses_each_event_timestamp(self):
        """Historical events must not be replaced by current-time context."""
        from system_context import collect_contexts
        first = make_event(timestamp=datetime(2026, 8, 24, 1, tzinfo=timezone.utc))
        second = make_event(timestamp=datetime(2026, 8, 24, 2, tzinfo=timezone.utc))
        with patch("system_context.collect_context", return_value={"ok": True}) as collect:
            envelope = collect_contexts([first, second])
        self.assertEqual(collect.call_count, 2)
        self.assertEqual(collect.call_args_list[0].kwargs["event_timestamp"], first.timestamp)
        self.assertEqual(collect.call_args_list[1].kwargs["event_timestamp"], second.timestamp)
        self.assertIn(first.event_id, envelope["by_event_id"])

    def test_dpkg_timestamp_window_is_historical(self):
        """Parsed DPKG activity is retained only inside the given interval."""
        from system_context import parse_dpkg_timestamp, timestamp_in_window
        inside = parse_dpkg_timestamp("2026-08-24 01:02:00 upgrade linux-image:amd64 1 2")
        outside = parse_dpkg_timestamp("2026-08-24 02:02:00 upgrade linux-image:amd64 1 2")
        self.assertIsNotNone(inside)
        since = inside - timedelta(minutes=1)
        until = inside + timedelta(minutes=1)
        self.assertTrue(timestamp_in_window(inside, since, until))
        self.assertFalse(timestamp_in_window(outside, since, until))


# ---------------------------------------------------------------------------
# Feature Engine Tests
# ---------------------------------------------------------------------------

class TestFeatureEngine(unittest.TestCase):

    def test_classify_component_kernel(self):
        self.assertEqual(classify_component("/boot/vmlinuz-6.1.0-51-amd64"), "KERNEL")

    def test_classify_component_initrd(self):
        self.assertEqual(classify_component("/boot/initrd.img-6.1.0-51-amd64"), "INITRD")

    def test_classify_component_system_map(self):
        self.assertEqual(classify_component("/boot/System.map-6.1.0-51-amd64"), "SYSTEM_MAP")

    def test_classify_component_config(self):
        self.assertEqual(classify_component("/boot/config-6.1.0-51-amd64"), "CONFIG")

    def test_classify_component_grub_cfg(self):
        self.assertEqual(classify_component("/boot/grub/grub.cfg"), "GRUB_CFG")

    def test_classify_component_grub_env(self):
        self.assertEqual(classify_component("/boot/grub/grubenv"), "GRUB_ENV")

    def test_classify_component_grub_mod(self):
        self.assertEqual(classify_component("/boot/grub/i386-pc/linux.mod"), "GRUB_MOD")

    def test_classify_component_grub_font(self):
        self.assertEqual(classify_component("/boot/grub/fonts/unicode.pf2"), "GRUB_FONT")

    def test_classify_component_grub_locale(self):
        self.assertEqual(classify_component("/boot/grub/locale/en.mo"), "GRUB_LOCALE")

    def test_classify_component_other_boot(self):
        self.assertEqual(classify_component("/boot/somefile"), "OTHER_BOOT")

    def test_classify_component_outside_boot(self):
        self.assertEqual(classify_component("/etc/passwd"), "UNKNOWN")

    def test_is_protected_vmlinuz(self):
        self.assertTrue(is_protected("/boot/vmlinuz-6.1.0-51-amd64"))

    def test_is_protected_initrd(self):
        self.assertTrue(is_protected("/boot/initrd.img-6.1.0-51-amd64"))

    def test_is_protected_grub_cfg(self):
        self.assertTrue(is_protected("/boot/grub/grub.cfg"))

    def test_is_not_protected_grub_mod(self):
        self.assertFalse(is_protected("/boot/grub/i386-pc/linux.mod"))

    def test_extract_single_event_features(self):
        """extract_single_event_features produces expected feature values."""
        event = make_event(
            path="/boot/grub/grub.cfg",
            status="MODIFIED",
            risk="CRITICAL",
            risk_score=100,
            events=["MODIFY", "CLOSE_WRITE"],
        )
        ef = extract_single_event_features(event)
        self.assertEqual(ef.component, "GRUB_CFG")
        self.assertTrue(ef.is_protected_file)
        self.assertEqual(ef.integrity_status, "MODIFIED")
        self.assertTrue(ef.has_hash_change)
        self.assertTrue(ef.has_modify)
        self.assertTrue(ef.has_close_write)
        self.assertFalse(ef.has_delete)

    def test_burst_detection(self):
        """extract_features_with_context detects burst of events on same path."""
        path = "/boot/vmlinuz-6.1.0-51-amd64"
        base_time = _now()
        events = [
            make_event(path=path, timestamp=base_time + timedelta(seconds=i))
            for i in range(7)  # 7 events in 6 seconds — should trigger burst
        ]
        features = extract_features_with_context(events, burst_window=60, burst_threshold=5)
        # Last events should have burst_flag=True
        burst_flags = [f.burst_flag for f in features]
        self.assertTrue(any(burst_flags))

    def test_no_burst_for_spread_events(self):
        """extract_features_with_context does not flag spread events as burst."""
        path = "/boot/vmlinuz-6.1.0-51-amd64"
        base_time = _now()
        events = [
            make_event(path=path, timestamp=base_time + timedelta(minutes=i * 10))
            for i in range(5)  # 5 events spread 10 minutes apart
        ]
        features = extract_features_with_context(events, burst_window=60, burst_threshold=5)
        self.assertFalse(any(f.burst_flag for f in features))

    def test_file_modify_count_increments(self):
        """extract_features_with_context correctly counts MODIFIED events per path."""
        path = "/boot/grub/grub.cfg"
        events = [
            make_event(path=path, status="MODIFIED", timestamp=_now() + timedelta(seconds=i))
            for i in range(3)
        ]
        features = extract_features_with_context(events)
        modify_counts = [f.file_modify_count for f in features]
        self.assertEqual(modify_counts, [1, 2, 3])

    def test_compute_aggregate_counts(self):
        """compute_aggregate produces correct status and risk counts."""
        events = [
            make_event(status="MODIFIED", risk="CRITICAL", risk_score=100,
                       path="/boot/vmlinuz-6.1.0-51-amd64"),
            make_event(status="UNCHANGED", risk="LOW", risk_score=0,
                       path="/boot/grub/grub.cfg"),
            make_event(status="UNTRACKED", risk="MEDIUM", risk_score=50,
                       path="/boot/unknown-file"),
        ]
        agg = compute_aggregate(events)
        self.assertEqual(agg.total_events, 3)
        self.assertEqual(agg.count_modified, 1)
        self.assertEqual(agg.count_unchanged, 1)
        self.assertEqual(agg.count_untracked, 1)
        self.assertEqual(agg.count_critical, 1)
        self.assertEqual(agg.count_low, 1)
        self.assertEqual(agg.count_medium, 1)

    def test_compute_aggregate_protected_counts(self):
        """compute_aggregate correctly counts protected file events."""
        events = [
            make_event(status="MODIFIED", path="/boot/vmlinuz-6.1.0-51-amd64"),
            make_event(status="UNCHANGED", path="/boot/grub/i386-pc/linux.mod"),
        ]
        agg = compute_aggregate(events)
        self.assertEqual(agg.protected_file_events, 1)
        self.assertEqual(agg.protected_file_modifications, 1)

    def test_compute_aggregate_empty_events(self):
        """compute_aggregate handles empty event list gracefully."""
        agg = compute_aggregate([])
        self.assertEqual(agg.total_events, 0)


# ---------------------------------------------------------------------------
# Profile Engine Tests
# ---------------------------------------------------------------------------

class TestProfileEngine(unittest.TestCase):

    def test_build_profile_from_events(self):
        """build_profile creates a valid profile from synthetic events."""
        from profile_engine import build_profile
        events = [
            make_event(status="UNCHANGED", risk="LOW", risk_score=0,
                       path="/boot/vmlinuz-6.1.0-51-amd64",
                       timestamp=_now() - timedelta(hours=i))
            for i in range(10)
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "events.jsonl"
            with log_path.open("w") as fh:
                for ev in events:
                    raw = {
                        "schema_version": 2,
                        "event_id": ev.event_id,
                        "timestamp": ev.timestamp.isoformat(),
                        "event_type": ev.event_type,
                        "source": ev.source,
                        "events": ev.events,
                        "path": ev.path,
                        "integrity_status": ev.integrity_status,
                        "risk": ev.risk,
                        "risk_score": ev.risk_score,
                        "reason": ev.reason,
                        "result": {},
                    }
                    fh.write(json.dumps(raw) + "\n")

            profile = build_profile(events_path=log_path)

            from profile_engine import PROFILE_SCHEMA_VERSION
            self.assertEqual(profile["schema_version"], PROFILE_SCHEMA_VERSION)
            self.assertEqual(profile["source_event_count"], 10)
            self.assertIn("status_distribution", profile)
            self.assertIn("risk_distribution", profile)
            self.assertIn("component_distribution", profile)
            self.assertEqual(profile["status_distribution"]["UNCHANGED"], 10)

    def test_build_profile_empty_events_raises(self):
        """build_profile raises ValueError with no events."""
        from profile_engine import build_profile
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "empty.jsonl"
            log_path.write_text("", encoding="utf-8")
            with self.assertRaises(ValueError):
                build_profile(events_path=log_path)

    def test_save_and_load_profile(self):
        """save_profile and load_profile round-trip correctly."""
        from profile_engine import load_profile, save_profile
        with tempfile.TemporaryDirectory() as tmpdir:
            profile_path = Path(tmpdir) / "behavior_profile.json"
            test_profile = {
                "schema_version": 1,
                "profile_version": 1,
                "source_event_count": 5,
                "test": True,
            }
            save_profile(test_profile, profile_path)
            loaded = load_profile(profile_path)
            self.assertIsNotNone(loaded)
            self.assertTrue(loaded["test"])
            self.assertEqual(loaded["profile_version"], 1)

    def test_load_profile_missing_returns_none(self):
        """load_profile returns None if profile does not exist."""
        from profile_engine import load_profile
        result = load_profile(Path("/nonexistent/behavior_profile.json"))
        self.assertIsNone(result)

    def test_load_profile_malformed_raises(self):
        """load_profile raises ValueError for malformed JSON."""
        from profile_engine import load_profile
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "profile.json"
            p.write_text("INVALID JSON}{", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_profile(p)


# ---------------------------------------------------------------------------
# Anomaly Detector Tests
# ---------------------------------------------------------------------------

class TestAnomalyDetector(unittest.TestCase):

    def test_modified_protected_file_is_anomalous(self):
        """MODIFIED protected file scores above ANOMALOUS_THRESHOLD."""
        from anomaly_detector import ANOMALOUS_THRESHOLD, analyze_events
        events = [
            make_event(
                path="/boot/grub/grub.cfg",
                status="MODIFIED",
                risk="CRITICAL",
                risk_score=100,
            )
        ]
        results, _ = analyze_events(events, profile=None)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].classification, "ANOMALOUS")
        self.assertGreaterEqual(results[0].score, ANOMALOUS_THRESHOLD)

    def test_unchanged_file_is_normal(self):
        """UNCHANGED file scores below SUSPICIOUS_THRESHOLD."""
        from anomaly_detector import SUSPICIOUS_THRESHOLD, analyze_events
        events = [
            make_event(
                path="/boot/vmlinuz-6.1.0-51-amd64",
                status="UNCHANGED",
                risk="LOW",
                risk_score=0,
                events=["MODIFY"],
            )
        ]
        results, _ = analyze_events(events, profile=None)
        self.assertEqual(results[0].classification, "NORMAL")
        self.assertLess(results[0].score, SUSPICIOUS_THRESHOLD)

    def test_untracked_file_is_suspicious_not_normal(self):
        """MEDIUM deterministic UNTRACKED evidence cannot be classified NORMAL."""
        from anomaly_detector import ANOMALOUS_THRESHOLD, analyze_events
        events = [make_event(path="/boot/somefile", status="UNTRACKED", risk="MEDIUM")]
        results, _ = analyze_events(events, profile=None)
        self.assertEqual(results[0].classification, "SUSPICIOUS")
        self.assertGreaterEqual(results[0].score, 25)
        self.assertLess(results[0].score, ANOMALOUS_THRESHOLD)

    def test_missing_kernel_is_anomalous(self):
        """MISSING kernel scores ANOMALOUS."""
        from anomaly_detector import ANOMALOUS_THRESHOLD, analyze_events
        events = [
            make_event(
                path="/boot/vmlinuz-6.1.0-51-amd64",
                status="MISSING",
                risk="CRITICAL",
                risk_score=95,
            )
        ]
        results, _ = analyze_events(events, profile=None)
        self.assertGreaterEqual(results[0].score, ANOMALOUS_THRESHOLD)

    def test_hash_error_on_protected_is_anomalous(self):
        """HASH_ERROR on protected file scores ANOMALOUS."""
        from anomaly_detector import ANOMALOUS_THRESHOLD, analyze_events
        events = [
            make_event(
                path="/boot/vmlinuz-6.1.0-51-amd64",
                status="HASH_ERROR",
                risk="CRITICAL",
                risk_score=90,
            )
        ]
        results, _ = analyze_events(events, profile=None)
        self.assertGreaterEqual(results[0].score, ANOMALOUS_THRESHOLD)

    def test_burst_raises_score(self):
        """Burst activity increases anomaly score."""
        from anomaly_detector import analyze_events
        path = "/boot/grub/grub.cfg"
        base_time = _now()
        events = [
            make_event(
                path=path, status="MODIFIED", risk="CRITICAL", risk_score=100,
                timestamp=base_time + timedelta(seconds=i),
            )
            for i in range(6)  # burst
        ]
        results, _ = analyze_events(events, profile=None)
        # At least the last results should have burst flagged
        max_score = max(r.score for r in results)
        self.assertEqual(max_score, 100)  # capped at 100

    def test_sequence_create_modify_delete_detected(self):
        """CREATE→MODIFY→DELETE sequence on protected file is detected."""
        from anomaly_detector import detect_sequences
        path = "/boot/grub/grub.cfg"
        base_time = _now()
        events = [
            make_event(path=path, status="UNTRACKED", events=["CREATE"],
                       timestamp=base_time),
            make_event(path=path, status="MODIFIED", events=["MODIFY"],
                       timestamp=base_time + timedelta(seconds=10)),
            make_event(path=path, status="MISSING", events=["DELETE"],
                       timestamp=base_time + timedelta(seconds=20)),
        ]
        findings = detect_sequences(events)
        types = [f["type"] for f in findings]
        self.assertIn("CREATE_MODIFY_DELETE_SEQUENCE", types)

    def test_multiple_protected_modifications_detected(self):
        """Multiple protected files modified rapidly is detected."""
        from anomaly_detector import detect_sequences
        base_time = _now()
        events = [
            make_event(path="/boot/vmlinuz-6.1.0-51-amd64", status="MODIFIED",
                       timestamp=base_time),
            make_event(path="/boot/initrd.img-6.1.0-51-amd64", status="MODIFIED",
                       timestamp=base_time + timedelta(seconds=30)),
        ]
        findings = detect_sequences(events)
        types = [f["type"] for f in findings]
        self.assertIn("MULTIPLE_PROTECTED_MODIFICATIONS", types)

    def test_empty_events_returns_empty(self):
        """analyze_events handles empty event list gracefully."""
        from anomaly_detector import analyze_events
        results, seqs = analyze_events([], profile=None)
        self.assertEqual(results, [])
        self.assertEqual(seqs, [])

    def test_score_capped_at_100(self):
        """Anomaly score never exceeds 100."""
        from anomaly_detector import analyze_events
        events = [
            make_event(
                path="/boot/grub/grub.cfg",
                status="MODIFIED",
                risk="CRITICAL",
                risk_score=100,
                events=["MODIFY", "Q_OVERFLOW"],
            )
        ]
        results, _ = analyze_events(events, profile=None)
        self.assertLessEqual(results[0].score, 100)


# ---------------------------------------------------------------------------
# Explainability Tests
# ---------------------------------------------------------------------------

class TestExplainability(unittest.TestCase):

    def test_explain_finding_has_all_fields(self):
        """explain_finding populates all required WHAT/WHERE/WHEN/WHY fields."""
        from anomaly_detector import AnomalyResult, RuleContribution
        from explainability import explain_finding

        event = make_event(
            path="/boot/grub/grub.cfg",
            status="MODIFIED",
            risk="CRITICAL",
            risk_score=100,
        )
        anomaly = AnomalyResult(
            classification="ANOMALOUS",
            score=80,
            event_id=event.event_id,
            path=event.path,
            timestamp_iso=event.timestamp.isoformat(),
            rules_triggered=[
                RuleContribution("R1", "Protected file modified", 60, "grub.cfg changed")
            ],
            reasons=["Protected boot artifact '/boot/grub/grub.cfg' hash changed."],
        )

        finding = explain_finding(anomaly, event, profile=None)

        self.assertEqual(finding.classification, "ANOMALOUS")
        self.assertEqual(finding.evidence_strength, 80)
        self.assertIn("grub.cfg", finding.where.lower() or finding.what.lower() or finding.change_detail.lower())
        self.assertTrue(len(finding.what) > 0)
        self.assertTrue(len(finding.recommendations) > 0)
        self.assertTrue(len(finding.evidence) > 0)

    def test_explain_all_filters_normal(self):
        """explain_all excludes NORMAL results by default."""
        from anomaly_detector import AnomalyResult
        from explainability import explain_all

        anomaly_results = [
            AnomalyResult("NORMAL", 5, "id1", "/boot/file1", _now().isoformat()),
            AnomalyResult("SUSPICIOUS", 30, "id2", "/boot/file2", _now().isoformat()),
            AnomalyResult("ANOMALOUS", 70, "id3", "/boot/grub/grub.cfg", _now().isoformat()),
        ]
        events = {
            "id2": make_event(path="/boot/file2", status="UNTRACKED", event_id="id2"),
            "id3": make_event(path="/boot/grub/grub.cfg", status="MODIFIED", risk="CRITICAL", event_id="id3"),
        }

        findings = explain_all(anomaly_results, events, profile=None)
        classifications = [f.classification for f in findings]
        self.assertNotIn("NORMAL", classifications)
        self.assertIn("SUSPICIOUS", classifications)
        self.assertIn("ANOMALOUS", classifications)

    def test_explain_all_sorted_by_strength(self):
        """explain_all returns findings sorted by evidence_strength descending."""
        from anomaly_detector import AnomalyResult
        from explainability import explain_all

        anomaly_results = [
            AnomalyResult("SUSPICIOUS", 30, "id1", "/boot/file1", _now().isoformat()),
            AnomalyResult("ANOMALOUS", 80, "id2", "/boot/grub/grub.cfg", _now().isoformat()),
        ]
        events = {
            "id1": make_event(path="/boot/file1", status="UNTRACKED", event_id="id1"),
            "id2": make_event(path="/boot/grub/grub.cfg", status="MODIFIED", risk="CRITICAL", event_id="id2"),
        }

        findings = explain_all(anomaly_results, events)
        scores = [f.evidence_strength for f in findings]
        self.assertEqual(scores, sorted(scores, reverse=True))


# ---------------------------------------------------------------------------
# Report Generator Tests
# ---------------------------------------------------------------------------

class TestReportGenerator(unittest.TestCase):

    def test_json_report_has_required_fields(self):
        """build_json_report produces dict with all required fields."""
        from anomaly_detector import AnomalyResult
        from report_generator import build_json_report

        events = [make_event(status="MODIFIED", risk="CRITICAL", risk_score=100)]
        anomaly_results = [AnomalyResult("ANOMALOUS", 80, events[0].event_id,
                                         events[0].path, events[0].timestamp.isoformat())]

        report = build_json_report(events, anomaly_results, [], [], profile=None)

        self.assertIn("schema_version", report)
        self.assertIn("analysis_summary", report)
        self.assertIn("profile_metadata", report)
        self.assertIn("findings", report)
        self.assertIn("limitations", report)
        self.assertIn("generated_at", report)
        self.assertTrue(len(report["limitations"]) > 0)

    def test_text_report_non_empty(self):
        """build_text_report produces non-empty text with key sections."""
        from anomaly_detector import AnomalyResult
        from report_generator import build_json_report, build_text_report

        events = [make_event(status="MODIFIED", risk="CRITICAL")]
        anomaly_results = [AnomalyResult("ANOMALOUS", 80, events[0].event_id,
                                         events[0].path, events[0].timestamp.isoformat())]
        json_report = build_json_report(events, anomaly_results, [], [], profile=None)
        text = build_text_report(json_report, [], [])

        self.assertIn("BOOTGUARD", text)
        self.assertIn("ANALYSIS SUMMARY", text)
        self.assertIn("LIMITATIONS", text)

    def test_generate_reports_writes_files(self):
        """generate_reports writes JSON and text files to disk."""
        from anomaly_detector import AnomalyResult
        from report_generator import generate_reports

        events = [make_event(status="UNCHANGED", risk="LOW")]
        anomaly_results = [AnomalyResult("NORMAL", 0, events[0].event_id,
                                         events[0].path, events[0].timestamp.isoformat())]

        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = Path(tmpdir) / "security_report.json"
            txt_path = Path(tmpdir) / "security_report.txt"

            generate_reports(events, anomaly_results, [], [], profile=None,
                             json_path=json_path, txt_path=txt_path)

            self.assertTrue(json_path.exists())
            self.assertTrue(txt_path.exists())

            # JSON should be parseable
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertIn("schema_version", data)

            # Text should be non-empty
            self.assertGreater(txt_path.stat().st_size, 100)


# ---------------------------------------------------------------------------
# Dataset Builder Tests
# ---------------------------------------------------------------------------

class TestDatasetBuilder(unittest.TestCase):

    def _write_events(self, tmpdir: Path, events: list[SecurityEvent]) -> Path:
        p = tmpdir / "events.jsonl"
        with p.open("w", encoding="utf-8") as fh:
            for ev in events:
                raw = {
                    "schema_version": 2,
                    "event_id": ev.event_id,
                    "timestamp": ev.timestamp.isoformat(),
                    "event_type": ev.event_type,
                    "source": ev.source,
                    "events": ev.events,
                    "path": ev.path,
                    "integrity_status": ev.integrity_status,
                    "risk": ev.risk,
                    "risk_score": ev.risk_score,
                    "reason": ev.reason,
                    "result": {},
                }
                fh.write(json.dumps(raw) + "\n")
        return p

    def test_build_dataset_creates_csv_and_json(self):
        """build_dataset writes CSV and JSON files."""
        from dataset_builder import build_dataset
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = Path(tmpdir)
            events = [
                make_event(status="MODIFIED", risk="CRITICAL", path="/boot/vmlinuz-6.1.0-51-amd64"),
                make_event(status="UNCHANGED", risk="LOW", path="/boot/grub/grub.cfg"),
            ]
            log_path = self._write_events(tmpdir, events)
            summary = build_dataset(log_path=log_path, out_dir=tmpdir, verbose=False)

            csv_path = tmpdir / "security_events.csv"
            json_path = tmpdir / "security_events.json"

            self.assertTrue(csv_path.exists())
            self.assertTrue(json_path.exists())
            self.assertEqual(summary["events_loaded"], 2)
            self.assertEqual(summary["features_extracted"], 2)

    def test_build_dataset_empty_log_creates_empty_files(self):
        """build_dataset creates valid but empty output for empty log."""
        from dataset_builder import build_dataset
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = Path(tmpdir)
            log_path = tmpdir / "events.jsonl"
            log_path.write_text("", encoding="utf-8")
            summary = build_dataset(log_path=log_path, out_dir=tmpdir, verbose=False)
            self.assertEqual(summary["events_loaded"], 0)
            self.assertEqual(summary["features_extracted"], 0)


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    unittest.main(verbosity=2)
