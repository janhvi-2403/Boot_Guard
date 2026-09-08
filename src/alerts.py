"""Local JSONL and journald-compatible real-time alert output."""
from __future__ import annotations
import json, logging
from datetime import datetime, timezone
from pathlib import Path
from storage import ALERT_LOG
logger = logging.getLogger("bootguard.alerts")
def emit_alert(event: dict) -> None:
    risk = str(event.get("risk", "LOW")).upper()
    if risk not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}: return
    alert = {"timestamp": datetime.now(timezone.utc).isoformat(), "severity": risk, "event": event}
    logger.warning("BOOTGUARD_ALERT %s %s", risk, event.get("path", "unknown"))
    try:
        ALERT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with ALERT_LOG.open("a", encoding="utf-8") as handle: handle.write(json.dumps(alert) + "\n")
    except OSError as exc: logger.warning("Unable to persist alert: %s", exc)
