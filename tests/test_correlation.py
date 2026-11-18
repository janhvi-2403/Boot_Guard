"""Unit tests for system context and package manager event correlation."""

from datetime import datetime, timezone, timedelta
from pathlib import Path
from src.core.correlation import correlate_finding, parse_dpkg_log


def test_correlate_finding_with_matching_dpkg_event():
    now = datetime.now(timezone.utc)
    mock_events = [
        {
            "timestamp": now.isoformat(),
            "dt": now,
            "action": "install",
            "details": "linux-image-6.1.0-25-amd64 6.1.106-3"
        }
    ]

    finding_ts = (now + timedelta(seconds=15)).isoformat()
    res = correlate_finding(
        file_path="/boot/vmlinuz-6.1.0-25-amd64",
        event_timestamp_iso=finding_ts,
        dpkg_events=mock_events,
        lock_active=False,
        window_seconds=120
    )

    assert res["is_expected"] is True
    assert res["status"] == "EXPECTED_PACKAGE_UPDATE"
    assert "linux-image" in res["matched_package"]
    assert res["requires_investigation"] is False


def test_correlate_finding_unexpected_when_outside_window():
    now = datetime.now(timezone.utc)
    old_time = now - timedelta(minutes=30)
    mock_events = [
        {
            "timestamp": old_time.isoformat(),
            "dt": old_time,
            "action": "install",
            "details": "linux-image-6.1.0-25-amd64 6.1.106-3"
        }
    ]

    finding_ts = now.isoformat()
    res = correlate_finding(
        file_path="/boot/vmlinuz-6.1.0-25-amd64",
        event_timestamp_iso=finding_ts,
        dpkg_events=mock_events,
        lock_active=False,
        window_seconds=120
    )

    assert res["is_expected"] is False
    assert res["status"] == "UNEXPECTED_MODIFICATION"
    assert res["requires_investigation"] is True


def test_correlate_finding_unconfirmed_active_lock():
    """Verify that an active lock alone does NOT prove authorization."""
    res = correlate_finding(
        file_path="/boot/grub/grub.cfg",
        event_timestamp_iso=datetime.now(timezone.utc).isoformat(),
        dpkg_events=[],
        lock_active=True
    )
    assert res["is_expected"] is False
    assert res["status"] == "TRANSACTION_LOCK_UNCONFIRMED"
    assert res["requires_investigation"] is True
