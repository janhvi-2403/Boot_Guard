"""Unit tests for Temporal Sequence Detector and Inotify Monitor."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import time
import pytest

from src.core.sequence import detect_sequence_patterns, SequenceFinding
from src.core.inotify_monitor import RealTimeBootMonitor


def test_dropper_pattern_detected():
    now = datetime.now(timezone.utc)
    target = "/boot/vmlinuz-test-dropper"
    
    events = [
        {"id": "e1", "path": target, "action": "CREATE", "timestamp": (now - timedelta(seconds=20)).isoformat()},
        {"id": "e2", "path": target, "action": "MODIFY", "timestamp": (now - timedelta(seconds=10)).isoformat()},
        {"id": "e3", "path": target, "action": "DELETE", "timestamp": now.isoformat()},
    ]

    findings = detect_sequence_patterns(events)
    assert len(findings) >= 1
    dropper = next((f for f in findings if f.pattern_id == "SEQ-01-DROPPER"), None)
    assert dropper is not None
    assert dropper.severity == "CRITICAL"
    assert dropper.path == target
    assert dropper.risk_score_delta == 40


def test_multi_target_boot_compromise_detected():
    now = datetime.now(timezone.utc)
    events = [
        {"path": "/boot/vmlinuz-6.1.0", "action": "MODIFY", "is_expected": False, "timestamp": (now - timedelta(seconds=15)).isoformat()},
        {"path": "/boot/grub/grub.cfg", "action": "MODIFY", "is_expected": False, "timestamp": now.isoformat()}
    ]

    findings = detect_sequence_patterns(events)
    multi = next((f for f in findings if f.pattern_id == "SEQ-03-MULTI-TARGET"), None)
    assert multi is not None
    assert multi.severity == "CRITICAL"
    assert multi.risk_score_delta == 30


def test_burst_activity_detected():
    now = datetime.now(timezone.utc)
    events = [
        {"path": f"/boot/file-{i}", "action": "MODIFY", "timestamp": (now - timedelta(seconds=i)).isoformat()}
        for i in range(6)
    ]

    findings = detect_sequence_patterns(events)
    burst = next((f for f in findings if f.pattern_id == "SEQ-04-BURST"), None)
    assert burst is not None
    assert burst.severity == "HIGH"


def test_real_time_monitor_lifecycle(temp_boot_dir):
    captured_events = []

    def on_event(ev):
        captured_events.append(ev)

    monitor = RealTimeBootMonitor(watch_dir=temp_boot_dir, on_event_callback=on_event)
    monitor.start(blocking=False)
    assert monitor.is_running

    # Trigger a file modification
    test_file = temp_boot_dir / "grub" / "grub.cfg"
    time.sleep(0.6)
    test_file.write_text("menuentry 'Tampered Entry' { halt }")
    time.sleep(1.2)

    monitor.stop()
    assert not monitor.is_running
    assert len(monitor.recent_events) >= 1
