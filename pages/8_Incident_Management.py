import sqlite3
from pathlib import Path
import streamlit as st
import pandas as pd

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "cybersentinel.db"

st.set_page_config(
    page_title="Incident Management | CyberSentinel",
    page_icon="🚨",
    layout="wide"
)

def load_incidents():
    conn = sqlite3.connect(DB_PATH)
    df = pd.read_sql_query(
        "SELECT * FROM security_incidents ORDER BY updated_at DESC",
        conn
    )
    conn.close()
    return df

def update_status(incident_id, status):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        UPDATE security_incidents
        SET status = ?, updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (status, incident_id)
    )
    conn.commit()
    conn.close()

st.title("Incident Management")
st.caption("Correlated security incidents | Investigation and response tracking")

df = load_incidents()

if df.empty:
    st.info("No correlated incidents available.")
    st.stop()

total = len(df)
open_count = int((df["status"] == "Open").sum())
investigating = int((df["status"] == "Investigating").sum())
resolved = int((df["status"] == "Resolved").sum())
critical = int((df["risk_level"] == "Critical").sum())

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total Incidents", total)
c2.metric("Open", open_count)
c3.metric("Investigating", investigating)
c4.metric("Resolved", resolved)
c5.metric("Critical Risk", critical)

st.divider()

st.subheader("Incident Filters")

f1, f2 = st.columns(2)

with f1:
    risk_filter = st.selectbox(
        "Risk Level",
        ["All", "Critical", "High", "Medium", "Low"]
    )

with f2:
    status_filter = st.selectbox(
        "Incident Status",
        ["All", "Open", "Investigating", "Resolved"]
    )

filtered = df.copy()

if risk_filter != "All":
    filtered = filtered[filtered["risk_level"] == risk_filter]

if status_filter != "All":
    filtered = filtered[filtered["status"] == status_filter]

st.subheader("Incident Records")

display_columns = [
    "id", "title", "source_ip", "risk_score",
    "risk_level", "status", "first_seen", "last_seen"
]

st.dataframe(
    filtered[display_columns],
    use_container_width=True,
    hide_index=True
)

st.divider()

st.subheader("Update Incident Status")

incident_options = {
    f"#{row.id} | {row.title} | {row.source_ip}": row.id
    for row in df.itertuples()
}

selected = st.selectbox(
    "Select Incident",
    list(incident_options.keys())
)

incident_id = incident_options[selected]
current = df.loc[df["id"] == incident_id].iloc[0]["status"]

new_status = st.selectbox(
    "New Status",
    ["Open", "Investigating", "Resolved"],
    index=["Open", "Investigating", "Resolved"].index(current)
)

if st.button("Update Incident", type="primary"):
    if new_status != current:
        update_status(incident_id, new_status)
        st.success(f"Incident #{incident_id} updated to {new_status}.")
        st.rerun()
    else:
        st.info("Incident already has this status.")

st.divider()

st.subheader("Selected Incident Details")

record = df[df["id"] == incident_id].iloc[0]

d1, d2, d3 = st.columns(3)
d1.metric("Risk Score", int(record["risk_score"]))
d2.metric("Risk Level", record["risk_level"])
d3.metric("Current Status", record["status"])

st.write("**Source IP:**", record["source_ip"])
st.write("**Incident:**", record["title"])
st.write("**MITRE Techniques:**", record["mitre_techniques"] or "Not mapped")
st.write("**Alert IDs:**", record["alert_ids"] or "Not available")

st.caption(
    "Status changes are stored in SQLite. This page tracks response workflow; "
    "it does not automatically block IPs or remediate AWS resources."
)
