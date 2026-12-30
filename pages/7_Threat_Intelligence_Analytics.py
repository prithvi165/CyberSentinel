import streamlit as st
import plotly.express as px
from services.soc_analytics import (
    load_threat_analytics,
    get_top_source_ips,
    get_detection_rules,
    get_alert_timeline
)

st.set_page_config(
    page_title="Threat Intelligence | CyberSentinel",
    page_icon="🔎",
    layout="wide"
)

st.title("Threat Intelligence Analytics")
st.caption("Security alert trends, suspicious source IPs and detection intelligence")

alerts, incidents = load_threat_analytics()

total = len(alerts)
critical = int((alerts["severity"] == "Critical").sum()) if total else 0
high = int((alerts["severity"] == "High").sum()) if total else 0
open_incidents = int((incidents["status"] == "Open").sum()) if not incidents.empty else 0

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Alerts", total)
c2.metric("Critical Alerts", critical)
c3.metric("High Alerts", high)
c4.metric("Open Incidents", open_incidents)

st.divider()

left, right = st.columns(2)

with left:
    st.subheader("Top Source IPs")
    top_ips = get_top_source_ips(alerts)
    if not top_ips.empty:
        fig = px.bar(
            top_ips,
            x="alert_count",
            y="source_ip",
            orientation="h",
            color="alert_count",
            labels={"alert_count": "Alerts", "source_ip": "Source IP"}
        )
        fig.update_layout(template="plotly_dark", yaxis={"categoryorder": "total ascending"})
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No source IP data available.")

with right:
    st.subheader("Most Frequent Detection Rules")
    rules = get_detection_rules(alerts)
    if not rules.empty:
        fig = px.bar(
            rules,
            x="alert_count",
            y="rule_name",
            orientation="h",
            labels={"alert_count": "Alerts", "rule_name": "Detection Rule"}
        )
        fig.update_layout(template="plotly_dark", yaxis={"categoryorder": "total ascending"})
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No detection rule data available.")

st.divider()

st.subheader("Alert Timeline")
timeline = get_alert_timeline(alerts)
if not timeline.empty:
    fig = px.line(
        timeline,
        x="date",
        y="alerts",
        markers=True,
        labels={"date": "Time", "alerts": "Alert Count"}
    )
    fig.update_layout(template="plotly_dark")
    st.plotly_chart(fig, use_container_width=True)
else:
    st.info("No timeline data available.")

st.divider()

st.subheader("Security Alert Records")
if not alerts.empty:
    st.dataframe(alerts, use_container_width=True, hide_index=True)
else:
    st.info("No security alerts recorded.")

st.subheader("Correlated Incidents")
if not incidents.empty:
    st.dataframe(incidents, use_container_width=True, hide_index=True)
else:
    st.info("No correlated incidents recorded.")

st.caption("CyberSentinel | Threat Intelligence Analytics | SQLite-backed data")
