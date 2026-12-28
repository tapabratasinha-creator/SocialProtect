"""
Structured JSON security audit logger with optional SQLite persistence.
All payloads pass through privacy.scrub_log_fields before emission.
"""

import json
import logging
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from .privacy import scrub_log_fields

audit_logger = logging.getLogger("socialprotect.audit")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_audit_table(db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                actor_hash TEXT,
                details_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC)"
        )
        conn.commit()
    finally:
        conn.close()


def record_audit_event(
    db_path: str,
    event_type: str,
    severity: str = "INFO",
    actor_hash: str = "",
    persist: bool = True,
    **details: Any,
) -> Dict[str, Any]:
    safe_details = scrub_log_fields(details)
    record = {
        "event_id": uuid.uuid4().hex[:16],
        "timestamp": utc_now(),
        "event_type": event_type,
        "severity": severity.upper(),
        "actor_hash": actor_hash or "anonymous",
        "details": safe_details,
    }
    audit_logger.info(json.dumps(record, ensure_ascii=False))

    if persist and db_path:
        try:
            conn = sqlite3.connect(db_path)
            try:
                conn.execute(
                    """
                    INSERT INTO audit_logs (event_id, timestamp, event_type, severity, actor_hash, details_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record["event_id"],
                        record["timestamp"],
                        record["event_type"],
                        record["severity"],
                        record["actor_hash"],
                        json.dumps(safe_details, ensure_ascii=False),
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        except Exception as exc:
            audit_logger.warning("audit_db_write_failed: %s", type(exc).__name__)

    return record


def list_audit_events(db_path: str, limit: int = 100) -> List[Dict[str, Any]]:
    bounded = max(1, min(limit, 500))
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "SELECT event_id, timestamp, event_type, severity, actor_hash, details_json "
            "FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
            (bounded,),
        ).fetchall()
        return [
            {
                "event_id": r[0],
                "timestamp": r[1],
                "event_type": r[2],
                "severity": r[3],
                "actor_hash": r[4],
                "details": json.loads(r[5]),
            }
            for r in rows
        ]
    finally:
        conn.close()
