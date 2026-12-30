
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "cybersentinel.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row

    return conn


def initialize_database():

    with get_connection() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open'
            )
        """)
 
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                description TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open',
                created_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS aws_processed_events (
                event_id TEXT PRIMARY KEY,
                processed_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_event_timestamp
            ON security_events(timestamp)
        """)


def insert_event(event):

    with get_connection() as conn:

        cursor = conn.execute("""
            INSERT INTO security_events (
                timestamp,
                source_ip,
                event_type,
                severity,
                source,
                description,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            event["timestamp"],
            event["source_ip"],
            event["event_type"],
            event["severity"],
            event["source"],
            event["description"],
            event.get("status", "Open")
        ))

        return cursor.lastrowid


def get_events(limit=500):

    with get_connection() as conn:

        rows = conn.execute("""
            SELECT *
            FROM security_events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]


def get_event_count():

    with get_connection() as conn:

        return conn.execute("""
            SELECT COUNT(*) FROM security_events
        """).fetchone()[0]


def update_event_status(event_id, status):

    with get_connection() as conn:

        conn.execute("""
            UPDATE security_events
            SET status = ?
            WHERE id = ?
        """, (status, event_id))


def clear_events():

    with get_connection() as conn:

        conn.execute("DELETE FROM security_events")


from datetime import datetime, timezone


def insert_alert(alert):

    with get_connection() as conn:

        cursor = conn.execute("""
            INSERT OR IGNORE INTO security_alerts (
                fingerprint,
                title,
                severity,
                source_ip,
                description,
                rule_name,
                status,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 'Open', ?)
        """, (
            alert["fingerprint"],
            alert["title"],
            alert["severity"],
            alert["source_ip"],
            alert["description"],
            alert["rule_name"],
            datetime.now(timezone.utc).isoformat()
        ))

        if cursor.rowcount == 0:
            return None

        return cursor.lastrowid


def get_alerts(limit=500):

    with get_connection() as conn:

        rows = conn.execute("""
            SELECT *
            FROM security_alerts
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]


def update_alert_status(alert_id, status):

    allowed = ["Open", "Investigating", "Resolved"]

    if status not in allowed:
        raise ValueError("Invalid alert status.")

    with get_connection() as conn:

        conn.execute("""
            UPDATE security_alerts
            SET status = ?
            WHERE id = ?
        """, (status, alert_id))
def get_processed_aws_event_ids():

    with get_connection() as conn:

        rows = conn.execute("""
            SELECT event_id
            FROM aws_processed_events
        """).fetchall()

        return {row["event_id"] for row in rows}


def mark_aws_event_processed(event_id):

    with get_connection() as conn:

        conn.execute("""
            INSERT OR IGNORE INTO aws_processed_events (
                event_id,
                processed_at
            )
            VALUES (?, ?)
        """, (
            event_id,
            datetime.now(timezone.utc).isoformat()
        ))
