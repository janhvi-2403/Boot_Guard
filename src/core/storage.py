"""ACID-compliant SQLite incident storage, audit trail, and query engine."""

import json
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("bootguard.storage")

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scan_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT UNIQUE NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    trust_score INTEGER NOT NULL,
    status TEXT NOT NULL,
    files_checked INTEGER NOT NULL,
    findings_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    path TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    expected_sha256 TEXT,
    observed_sha256 TEXT,
    details TEXT,
    reasons_json TEXT,
    correlation_json TEXT,
    timestamp TEXT NOT NULL,
    FOREIGN KEY(session_id) REFERENCES scan_sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_trail (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    action TEXT NOT NULL,
    operator TEXT NOT NULL,
    details TEXT,
    status TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(session_id);
CREATE INDEX IF NOT EXISTS idx_findings_path ON findings(path);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_timestamp ON findings(timestamp);
"""


class StorageCorruptionError(Exception):
    """Raised when the SQLite database file cannot be accessed due to disk corruption."""
    pass


class IncidentStore:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0)
            conn.row_factory = sqlite3.Row
            return conn
        except sqlite3.DatabaseError as e:
            raise StorageCorruptionError(f"Database access failure at {self.db_path}: {e}")

    def _init_db(self) -> None:
        """Initialize database tables and WAL mode safely."""
        try:
            with self._get_connection() as conn:
                conn.executescript(SCHEMA_SQL)
        except sqlite3.DatabaseError as e:
            raise StorageCorruptionError(f"Database schema initialization failure at {self.db_path}: {e}")

    def log_audit_action(self, action: str, operator: str, details: str, status: str = "SUCCESS") -> None:
        """Record an administrative or operational event in the audit trail."""
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            with self._get_connection() as conn:
                conn.execute(
                    "INSERT INTO audit_trail (timestamp, action, operator, details, status) VALUES (?, ?, ?, ?, ?)",
                    (now_iso, str(action)[:64], str(operator)[:64], str(details)[:512], str(status)[:32])
                )
        except sqlite3.DatabaseError as e:
            logger.error(f"Failed to record audit trail: {e}")
            raise StorageCorruptionError(f"Audit log write failure: {e}")

    def record_scan_session(
        self,
        session_id: str,
        started_at: str,
        completed_at: str,
        trust_summary: Dict[str, Any],
        findings: List[Dict[str, Any]]
    ) -> None:
        """Atomically record a scan session and all its associated findings."""
        try:
            with self._get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO scan_sessions (
                        session_id, started_at, completed_at, trust_score, status, files_checked, findings_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        started_at,
                        completed_at,
                        int(trust_summary.get("trust_score", 100)),
                        str(trust_summary.get("status", "TRUSTED")),
                        len(findings),
                        len([f for f in findings if f.get("category") != "UNCHANGED"])
                    )
                )

                for f in findings:
                    reasons_str = json.dumps(f.get("reasons", []))
                    corr_str = json.dumps(f.get("correlation", {}))
                    conn.execute(
                        """
                        INSERT INTO findings (
                            session_id, path, category, severity, risk_score,
                            expected_sha256, observed_sha256, details, reasons_json, correlation_json, timestamp
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            session_id,
                            str(f.get("path")),
                            str(f.get("category")),
                            str(f.get("severity", "LOW")),
                            int(f.get("risk_score", 0)),
                            f.get("expected_sha256"),
                            f.get("observed_sha256"),
                            str(f.get("details", "")),
                            reasons_str,
                            corr_str,
                            str(f.get("timestamp", datetime.now(timezone.utc).isoformat()))
                        )
                    )
        except sqlite3.DatabaseError as e:
            raise StorageCorruptionError(f"Failed to record scan session: {e}")

    def query_findings(
        self,
        severity: Optional[str] = None,
        path_pattern: Optional[str] = None,
        category: Optional[str] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """Query findings with safe parameterized filters and bounded limit."""
        # Validate and bound limit
        bounded_limit = max(1, min(1000, int(limit)))

        query = "SELECT * FROM findings WHERE 1=1"
        params: List[Any] = []

        valid_severities = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        if severity and severity.upper() in valid_severities:
            query += " AND severity = ?"
            params.append(severity.upper())
        if path_pattern:
            query += " AND path LIKE ?"
            params.append(f"%{path_pattern}%")
        if category:
            query += " AND category = ?"
            params.append(category.upper())

        query += " ORDER BY id DESC LIMIT ?"
        params.append(bounded_limit)

        try:
            with self._get_connection() as conn:
                rows = conn.execute(query, params).fetchall()
                results = []
                for r in rows:
                    item = dict(r)
                    item["reasons"] = json.loads(item["reasons_json"]) if item["reasons_json"] else []
                    item["correlation"] = json.loads(item["correlation_json"]) if item["correlation_json"] else {}
                    results.append(item)
                return results
        except sqlite3.DatabaseError as e:
            raise StorageCorruptionError(f"Findings query failure: {e}")

    def get_recent_sessions(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Retrieve recent scan session metadata safely."""
        bounded_limit = max(1, min(100, int(limit)))
        try:
            with self._get_connection() as conn:
                rows = conn.execute("SELECT * FROM scan_sessions ORDER BY id DESC LIMIT ?", (bounded_limit,)).fetchall()
                return [dict(r) for r in rows]
        except sqlite3.DatabaseError as e:
            raise StorageCorruptionError(f"Sessions query failure: {e}")
