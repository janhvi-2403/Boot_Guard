"""Canonical, versioned BootGuard artifact layout.

All runtime evidence is rooted at ``BOOTGUARD_DATA_DIR`` (default
``/var/lib/bootguard``).  Raw events remain in ``BOOTGUARD_LOG_DIR`` by
default so administrators can place the append-only journal on log storage.
No module should read the legacy ``reports/`` directory at runtime.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

DATA_DIR = Path(os.environ.get("BOOTGUARD_DATA_DIR", "/var/lib/bootguard"))
LOG_DIR = Path(os.environ.get("BOOTGUARD_LOG_DIR", "/var/log/bootguard"))
BASELINE_DIR = DATA_DIR / "baseline"
EVENTS_DIR = DATA_DIR / "events"
INCIDENTS_DIR = DATA_DIR / "incidents"
REPORTS_DIR = DATA_DIR / "reports"
TIMELINE_DIR = DATA_DIR / "timeline"
MODELS_DIR = DATA_DIR / "models"
STATE_DIR = DATA_DIR / "state"

BASELINE_FILE = BASELINE_DIR / "boot_baseline.json"
EVENT_LOG = LOG_DIR / "events.jsonl"
ALERT_LOG = LOG_DIR / "alerts.jsonl"
INCIDENTS_FILE = INCIDENTS_DIR / "incidents.json"
REPORT_FILE = REPORTS_DIR / "security_report.json"
REPORT_TEXT_FILE = REPORTS_DIR / "security_report.txt"
TIMELINE_FILE = TIMELINE_DIR / "security_timeline.json"
CAPABILITIES_FILE = STATE_DIR / "capabilities.json"
TRUST_SCORE_FILE = STATE_DIR / "trust_score.json"
PROFILE_FILE = STATE_DIR / "behavior_profile.json"
MODEL_PATH = MODELS_DIR / "bootguard_anomaly_model.joblib"
MODEL_METADATA_FILE = MODELS_DIR / "ml_model_metadata.json"

def ensure_runtime_dirs() -> None:
    for directory in (BASELINE_DIR, EVENTS_DIR, INCIDENTS_DIR, REPORTS_DIR,
                      TIMELINE_DIR, MODELS_DIR, STATE_DIR, LOG_DIR):
        directory.mkdir(parents=True, exist_ok=True)

def atomic_json(path: Path, data: Any, *, mode: int = 0o640) -> Path:
    """Atomically write JSON evidence; callers retain ownership of contents."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True, default=str)
            handle.write("\n")
        os.replace(temporary, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return path

def read_json(path: Path, fallback: Any) -> Any:
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return fallback
