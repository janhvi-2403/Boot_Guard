"""
Enterprise Multi-Channel Real-Time Alert Dispatcher for BootGuard.

Dispatches security notifications across:
1. Append-only JSONL security alert log (/var/log/bootguard/alerts.jsonl).
2. Linux systemd-journald / Syslog with severity priority mapping.
3. Webhook / SIEM HTTP endpoint integration.
4. Local terminal console notifications.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib import request, error

logger = logging.getLogger("bootguard.alerts")

DEFAULT_ALERT_LOG = Path("/var/log/bootguard/alerts.jsonl")

# Syslog severity levels
SYSLOG_LEVELS = {
    "CRITICAL": 2,  # LOG_CRIT
    "HIGH": 3,      # LOG_ERR
    "MEDIUM": 4,    # LOG_WARNING
    "LOW": 6        # LOG_INFO
}


class AlertDispatcher:
    """Manages multi-channel dispatch of BootGuard security incidents."""

    def __init__(self, alert_log_path: Path = DEFAULT_ALERT_LOG, webhook_url: Optional[str] = None):
        self.alert_log_path = Path(alert_log_path)
        self.webhook_url = webhook_url

    def emit_alert(self, finding: Dict[str, Any], context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Format and emit an alert payload across all enabled channels.
        """
        sev = str(finding.get("severity", "LOW")).upper()
        risk = int(finding.get("risk_score", 0))
        path = str(finding.get("path", "UNKNOWN"))
        cat = str(finding.get("category", "MODIFIED"))
        reasons = finding.get("reasons", [])

        alert_record = {
            "alert_id": f"ALERT-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{os.getpid()}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": sev,
            "syslog_priority": SYSLOG_LEVELS.get(sev, 6),
            "risk_score": risk,
            "path": path,
            "category": cat,
            "reasons": reasons,
            "context": context or {},
            "dispatched_channels": []
        }

        # 1. Console / Standard Logger
        self._dispatch_logger(alert_record)
        alert_record["dispatched_channels"].append("LOGGER")

        # 2. Systemd-journald / syslog
        if self._dispatch_journald(alert_record):
            alert_record["dispatched_channels"].append("JOURNALD")

        # 3. Optional Webhook
        if self.webhook_url and self._dispatch_webhook(alert_record):
            alert_record["dispatched_channels"].append("WEBHOOK")

        # 4. Append-only JSONL log, written last so the stored record lists every channel
        alert_record["dispatched_channels"].append("JSONL_FILE")
        if not self._dispatch_file_log(alert_record):
            alert_record["dispatched_channels"].remove("JSONL_FILE")

        return alert_record

    def _dispatch_logger(self, alert: Dict[str, Any]) -> None:
        msg = f"[BOOTGUARD_ALERT] [{alert['severity']}] Path: {alert['path']} | Risk: {alert['risk_score']}/100"
        if alert["severity"] in ("CRITICAL", "HIGH"):
            logger.error(msg)
        else:
            logger.warning(msg)

    def _dispatch_file_log(self, alert: Dict[str, Any]) -> bool:
        try:
            self.alert_log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.alert_log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(alert) + "\n")
            return True
        except (PermissionError, OSError) as e:
            logger.warning(f"Could not persist alert to file: {e}")
            return False

    def _dispatch_journald(self, alert: Dict[str, Any]) -> bool:
        """Forward to systemd-journald or syslog if available."""
        try:
            from systemd import journal
            journal.send(
                MESSAGE=f"BootGuard Alert: [{alert['severity']}] {alert['path']} ({alert['category']})",
                PRIORITY=alert["syslog_priority"],
                BOOTGUARD_SEVERITY=alert["severity"],
                BOOTGUARD_RISK_SCORE=str(alert["risk_score"]),
                BOOTGUARD_PATH=alert["path"]
            )
            return True
        except (ImportError, Exception):
            pass

        try:
            import syslog
            syslog.syslog(
                alert["syslog_priority"],
                f"BootGuard Alert: [{alert['severity']}] {alert['path']} - Risk: {alert['risk_score']}"
            )
            return True
        except (ImportError, Exception):
            return False

    def _dispatch_webhook(self, alert: Dict[str, Any]) -> bool:
        """Send HTTP POST JSON notification to configured SIEM / Webhook endpoint."""
        if not self.webhook_url:
            return False
        try:
            data = json.dumps(alert).encode("utf-8")
            req = request.Request(
                self.webhook_url,
                data=data,
                headers={"Content-Type": "application/json", "User-Agent": "BootGuard-Alert-Dispatcher/1.0"},
                method="POST"
            )
            with request.urlopen(req, timeout=3.0) as resp:
                return resp.status in (200, 201, 202, 204)
        except (error.URLError, OSError, TimeoutError) as e:
            logger.warning(f"Webhook alert dispatch failed: {e}")
            return False
