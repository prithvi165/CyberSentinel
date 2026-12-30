import sqlite3
import pandas as pd
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "cybersentinel.db"


def load_threat_analytics():
    conn = sqlite3.connect(DB_PATH)

    alerts = pd.read_sql_query(
        """
        SELECT id, title, severity, source_ip,
               rule_name, status, created_at
        FROM security_alerts
        ORDER BY created_at DESC
        """,
        conn
    )

    incidents = pd.read_sql_query(
        """
        SELECT id, title, source_ip, risk_score,
               risk_level, status, first_seen, last_seen
        FROM security_incidents
        ORDER BY updated_at DESC
        """,
        conn
    )

    conn.close()

    if not alerts.empty:
        alerts["created_at"] = pd.to_datetime(
            alerts["created_at"],
            utc=True,
            errors="coerce"
        )

    return alerts, incidents


def get_top_source_ips(alerts, limit=10):
    if alerts.empty:
        return pd.DataFrame(columns=["source_ip", "alert_count"])

    return (
        alerts.groupby("source_ip")
        .size()
        .reset_index(name="alert_count")
        .sort_values("alert_count", ascending=False)
        .head(limit)
    )


def get_detection_rules(alerts, limit=10):
    if alerts.empty:
        return pd.DataFrame(columns=["rule_name", "alert_count"])

    return (
        alerts.groupby("rule_name")
        .size()
        .reset_index(name="alert_count")
        .sort_values("alert_count", ascending=False)
        .head(limit)
    )


def get_alert_timeline(alerts):
    if alerts.empty:
        return pd.DataFrame(columns=["date", "alerts"])

    data = alerts.dropna(subset=["created_at"]).copy()

    if data.empty:
        return pd.DataFrame(columns=["date", "alerts"])

    data["date"] = data["created_at"].dt.floor("h")

    return (
        data.groupby("date")
        .size()
        .reset_index(name="alerts")
        .sort_values("date")
    )
