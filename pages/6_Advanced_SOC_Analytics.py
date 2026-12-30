import sqlite3
import hashlib
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timezone, timedelta

import streamlit as st
import pandas as pd
import plotly.express as px

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "cybersentinel.db"

st.set_page_config(
    page_title="Advanced SOC Analytics | CyberSentinel",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- DATABASE ----------------

def db():
    return sqlite3.connect(DB_PATH, timeout=20)

def initialize_incidents():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                correlation_key TEXT UNIQUE NOT NULL,
                source_ip TEXT NOT NULL,
                title TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                mitre_techniques TEXT,
                alert_ids TEXT,
                status TEXT DEFAULT 'Open',
                first_seen TEXT,
                last_seen TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

def load_alerts():
    with db() as conn:
        return pd.read_sql_query("""
            SELECT id, fingerprint, title, severity, source_ip,
                   description, rule_name, status, created_at
            FROM security_alerts
            ORDER BY created_at DESC
        """, conn)

def load_incidents():
    with db() as conn:
        return pd.read_sql_query("""
            SELECT * FROM security_incidents
            ORDER BY risk_score DESC, updated_at DESC
        """, conn)

# ---------------- MITRE ATT&CK ----------------

MITRE_RULES = {
    "Failed AWS Console Login": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access"
    },
    "Sensitive IAM Activity": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence"
    },
    "Critical CloudTrail Configuration Change": {
        "id": "T1562.008",
        "name": "Disable Cloud Logs",
        "tactic": "Defense Evasion"
    },
    "Security Group Configuration Changed": {
        "id": "T1562.007",
        "name": "Disable or Modify Cloud Firewall",
        "tactic": "Defense Evasion"
    },
    "Failed AWS API Operation": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access"
    }
}

def map_mitre(rule_name):
    for key, value in MITRE_RULES.items():
        if key.lower() in str(rule_name).lower():
            return value

    name = str(rule_name).lower()

    if "brute" in name or "login" in name:
        return {
            "id": "T1110",
            "name": "Brute Force",
            "tactic": "Credential Access"
        }

    if "iam" in name or "access key" in name:
        return {
            "id": "T1098",
            "name": "Account Manipulation",
            "tactic": "Persistence"
        }

    return {
        "id": "Unmapped",
        "name": "Manual analysis required",
        "tactic": "Unclassified"
    }

# ---------------- RISK ENGINE ----------------

WEIGHTS = {
    "Critical": 40,
    "High": 25,
    "Medium": 15,
    "Low": 5
}

def calculate_risk(alerts):
    score = sum(
        WEIGHTS.get(str(a["severity"]), 0)
        for a in alerts
    )

    if len(alerts) >= 2:
        score += 10

    if len(alerts) >= 4:
        score += 10

    distinct_rules = {
        str(a["rule_name"]) for a in alerts
    }

    if len(distinct_rules) >= 2:
        score += 10

    if any(a["severity"] == "Critical" for a in alerts):
        score += 10

    return min(score, 100)

def risk_level(score):
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"

# ---------------- CORRELATION ENGINE ----------------

def correlate_alerts(alerts, window_minutes):
    if alerts.empty:
        return []

    df = alerts.copy()
    df = df.dropna(subset=["source_ip"])
    df = df[
        ~df["source_ip"].astype(str).str.lower().isin(
            ["", "unknown", "none", "null"]
        )
    ]

    df["parsed_time"] = pd.to_datetime(
        df["created_at"], utc=True, errors="coerce"
    )
    df = df.dropna(subset=["parsed_time"])

    cutoff = pd.Timestamp.now(tz="UTC") - pd.Timedelta(
        minutes=window_minutes
    )
    df = df[df["parsed_time"] >= cutoff]

    grouped = defaultdict(list)

    for _, row in df.iterrows():
        grouped[str(row["source_ip"])].append(row.to_dict())

    incidents = []

    for ip, records in grouped.items():
        if len(records) < 2:
            continue

        score = calculate_risk(records)

        techniques = {
            map_mitre(r["rule_name"])["id"]
            for r in records
        }

        first = min(r["parsed_time"] for r in records)
        last = max(r["parsed_time"] for r in records)

        ids = sorted(int(r["id"]) for r in records)

        key_data = ip + ":" + ",".join(map(str, ids))
        correlation_key = hashlib.sha256(
            key_data.encode()
        ).hexdigest()

        incidents.append({
            "correlation_key": correlation_key,
            "source_ip": ip,
            "title": f"Correlated suspicious activity from {ip}",
            "risk_score": score,
            "risk_level": risk_level(score),
            "mitre_techniques": sorted(techniques),
            "alert_ids": ids,
            "alert_count": len(records),
            "first_seen": first.isoformat(),
            "last_seen": last.isoformat(),
            "alerts": records
        })

    return sorted(
        incidents,
        key=lambda x: x["risk_score"],
        reverse=True
    )

# ---------------- INCIDENT MANAGEMENT ----------------

def sync_incidents(incidents):
    now = datetime.now(timezone.utc).isoformat()

    with db() as conn:
        for item in incidents:
            conn.execute("""
                INSERT INTO security_incidents (
                    correlation_key, source_ip, title,
                    risk_score, risk_level, mitre_techniques,
                    alert_ids, status, first_seen, last_seen,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?, ?)
                ON CONFLICT(correlation_key)
                DO UPDATE SET
                    risk_score = excluded.risk_score,
                    risk_level = excluded.risk_level,
                    mitre_techniques = excluded.mitre_techniques,
                    alert_ids = excluded.alert_ids,
                    first_seen = excluded.first_seen,
                    last_seen = excluded.last_seen,
                    updated_at = excluded.updated_at
            """, (
                item["correlation_key"],
                item["source_ip"],
                item["title"],
                item["risk_score"],
                item["risk_level"],
                ", ".join(item["mitre_techniques"]),
                ",".join(map(str, item["alert_ids"])),
                item["first_seen"],
                item["last_seen"],
                now,
                now
            ))

def update_incident(incident_id, status):
    with db() as conn:
        conn.execute("""
            UPDATE security_incidents
            SET status = ?, updated_at = ?
            WHERE id = ?
        """, (
            status,
            datetime.now(timezone.utc).isoformat(),
            incident_id
        ))

# ---------------- UI ----------------

initialize_incidents()

st.title("🛡️ Advanced SOC Analytics")
st.caption(
    "CyberSentinel | Threat Correlation, Risk Intelligence "
    "and Incident Management"
)

col1, col2 = st.columns([3, 1])

with col1:
    st.markdown("### Security Operations Center")

with col2:
    window = st.selectbox(
        "Correlation Window",
        [15, 30, 60, 120, 360, 1440],
        index=2,
        format_func=lambda x: f"{x} minutes" if x < 1440 else "24 hours"
    )

try:
    alerts = load_alerts()
    correlated = correlate_alerts(alerts, window)
    sync_incidents(correlated)
    incidents_df = load_incidents()

except Exception as error:
    st.error(f"Dashboard error: {error}")
    st.stop()

# KPI SECTION

total_alerts = len(alerts)
total_incidents = len(correlated)

critical_count = sum(
    i["risk_level"] == "Critical" for i in correlated
)

high_count = sum(
    i["risk_level"] == "High" for i in correlated
)

open_count = (
    int((incidents_df["status"] == "Open").sum())
    if not incidents_df.empty else 0
)

k1, k2, k3, k4, k5 = st.columns(5)

k1.metric("Total Alerts", total_alerts)
k2.metric("Correlated Incidents", total_incidents)
k3.metric("Critical Risk", critical_count)
k4.metric("High Risk", high_count)
k5.metric("Open Incidents", open_count)

st.divider()

# CORRELATED INCIDENTS

st.subheader("🔍 Threat Correlation")

if not correlated:
    st.info(
        "No correlated alerts found in the selected time window. "
        "Single alerts are not automatically grouped into incidents."
    )
else:
    display_data = []

    for item in correlated:
        display_data.append({
            "Source IP": item["source_ip"],
            "Alerts": item["alert_count"],
            "Risk Score": item["risk_score"],
            "Risk Level": item["risk_level"],
            "MITRE Techniques": ", ".join(
                item["mitre_techniques"]
            ),
            "First Seen": item["first_seen"],
            "Last Seen": item["last_seen"]
        })

    st.dataframe(
        pd.DataFrame(display_data),
        use_container_width=True,
        hide_index=True
    )

    selected_ip = st.selectbox(
        "Inspect correlated source IP",
        [i["source_ip"] for i in correlated]
    )

    selected = next(
        i for i in correlated
        if i["source_ip"] == selected_ip
    )

    st.markdown(f"### Investigation: `{selected_ip}`")

    st.progress(
        selected["risk_score"] / 100,
        text=f"Risk score: {selected['risk_score']}/100"
    )

    st.write("Risk level:", selected["risk_level"])
    st.write("Related alert IDs:", selected["alert_ids"])

    st.markdown("#### Detection evidence")

    evidence = []

    for alert in selected["alerts"]:
        evidence.append({
            "Alert ID": alert["id"],
            "Title": alert["title"],
            "Severity": alert["severity"],
            "Rule": alert["rule_name"],
            "Time": alert["created_at"]
        })

    st.dataframe(
        pd.DataFrame(evidence),
        use_container_width=True,
        hide_index=True
    )

# MITRE SECTION

st.divider()
st.subheader("🎯 MITRE ATT&CK Mapping")

mitre_rows = []

for _, alert in alerts.iterrows():
    technique = map_mitre(alert["rule_name"])

    mitre_rows.append({
        "Alert ID": alert["id"],
        "Detection Rule": alert["rule_name"],
        "Technique ID": technique["id"],
        "Technique": technique["name"],
        "Tactic": technique["tactic"]
    })

if mitre_rows:
    st.dataframe(
        pd.DataFrame(mitre_rows).drop_duplicates(),
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No alert records available for MITRE mapping.")

# TIMELINE

st.divider()
st.subheader("📈 Security Attack Timeline")

if not alerts.empty:
    timeline = alerts.copy()

    timeline["Time"] = pd.to_datetime(
        timeline["created_at"], utc=True, errors="coerce"
    )

    timeline = timeline.dropna(subset=["Time"])

    if not timeline.empty:
        fig = px.scatter(
            timeline,
            x="Time",
            y="source_ip",
            color="severity",
            hover_data=[
                "title",
                "rule_name",
                "id"
            ],
            title="Security Alert Timeline"
        )

        fig.update_layout(
            template="plotly_dark",
            height=450,
            xaxis_title="Event Time",
            yaxis_title="Source IP"
        )

        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No valid timestamps available.")
else:
    st.info("No alerts available for timeline.")

# INCIDENT MANAGEMENT

st.divider()
st.subheader("🚨 Incident Management")

if incidents_df.empty:
    st.info("No incidents have been generated yet.")
else:
    st.dataframe(
        incidents_df[
            [
                "id", "source_ip", "risk_score",
                "risk_level", "status",
                "first_seen", "last_seen"
            ]
        ],
        use_container_width=True,
        hide_index=True
    )

    incident_ids = incidents_df["id"].astype(int).tolist()

    selected_id = st.selectbox(
        "Select incident ID",
        incident_ids
    )

    selected_incident = incidents_df[
        incidents_df["id"] == selected_id
    ].iloc[0]

    st.write(
        f"Incident: {selected_incident['title']}"
    )

    st.write(
        f"Current status: {selected_incident['status']}"
    )

    new_status = st.selectbox(
        "Update incident status",
        ["Open", "Investigating", "Resolved"],
        index=(
            ["Open", "Investigating", "Resolved"].index(
                selected_incident["status"]
            )
            if selected_incident["status"] in
            ["Open", "Investigating", "Resolved"]
            else 0
        )
    )

    if st.button("Save Incident Status", type="primary"):
        update_incident(selected_id, new_status)
        st.success("Incident status updated.")
        st.rerun()

# FOOTER

st.divider()

st.caption(
    "CyberSentinel Advanced SOC Analytics | Phase 6 | "
    "Risk scoring is heuristic and requires tuning before production use."
)

if st.button("Refresh SOC Analytics"):
    st.rerun()
