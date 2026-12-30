from services.aws_detection import analyze_aws_events
from services.aws_service import (
    get_aws_events,
    analyze_new_aws_events
)
from services.osint_service import investigate_ip
from services.domain_service import get_dns_records
import streamlit as st
import pandas as pd
import plotly.express as px
import ipaddress

from streamlit_autorefresh import st_autorefresh

from services.database import (
    initialize_database,
    insert_event,
    get_events,
    get_event_count,
    update_event_status,
    clear_events,
    get_alerts,
    update_alert_status
)

from modules.event_engine import (
    generate_event,
    create_custom_event
)

from modules.threat_detection import record_event

# ---------------- CONFIGURATION ----------------

st.set_page_config(
    page_title="CyberSentinel | Live SOC",
    page_icon="🛡️",
    layout="wide"
)

initialize_database()

# ---------------- LIVE REFRESH ----------------

st_autorefresh(
    interval=3000,
    key="soc_refresh"
)

# ---------------- CUSTOM THEME ----------------

st.markdown("""
<style>
.stApp {
    background: #080d18;
    color: #e6edf7;
}

[data-testid="stSidebar"] {
    background: #0c1424;
    border-right: 1px solid #23344e;
}

[data-testid="stMetric"] {
    background: #111c2e;
    border: 1px solid #23344e;
    border-radius: 12px;
    padding: 18px;
}

[data-testid="stMetricValue"] {
    color: #38bdf8;
}

h1, h2, h3 {
    color: #f1f5f9 !important;
}

.stButton button {
    border-radius: 8px;
    font-weight: 600;
}

</style>
""", unsafe_allow_html=True)

# ---------------- SIDEBAR ----------------

with st.sidebar:

    st.markdown("# 🛡️ CyberSentinel")

    st.caption("UNIFIED SECURITY OPERATIONS")

    st.divider()

    page = st.radio(
        "NAVIGATION",
        [
            "SOC Overview",
            "Event Explorer",
            "Event Simulator",
            "OSINT Intelligence",
            "Domain Intelligence",
            "Threat Detection",
            "System Information",
            "AWS Cloud Monitoring",
            "Advanced SOC Analytics"
        ]
    )

    st.divider()

    st.markdown("### SYSTEM STATUS")

    st.success("● Application Online")

    st.info("● SQLite Connected")

    st.warning("● Simulation Mode")

    st.caption("Version 2.0")

if page == "Advanced SOC Analytics":
    st.switch_page("pages/6_Advanced_SOC_Analytics.py")

# ---------------- DATA ----------------

events = get_events()

df = pd.DataFrame(events)

if not df.empty:
    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        utc=True,
        errors="coerce"
    )

# ---------------- HEADER ----------------

left, right = st.columns([3, 1])

with left:
    st.title("Security Operations Center")
    st.caption(
        "Real-time Security Event Monitoring & Threat Intelligence"
    )

with right:
    st.markdown("### 🟢 LIVE MONITORING")
    st.caption("Refresh interval: 3 seconds")

st.divider()

# ---------------- SOC OVERVIEW ----------------

if page == "SOC Overview":

    import sqlite3

    st.subheader("Security Operations Dashboard")
    st.caption("Live security events, alerts and correlated incidents")

    conn = sqlite3.connect("data/cybersentinel.db")
    conn.row_factory = sqlite3.Row

    alerts = conn.execute(
        "SELECT * FROM security_alerts ORDER BY created_at DESC"
    ).fetchall()

    incidents = conn.execute(
        "SELECT * FROM security_incidents ORDER BY updated_at DESC"
    ).fetchall()

    alert_df = pd.DataFrame([dict(a) for a in alerts])
    incident_df = pd.DataFrame([dict(i) for i in incidents])

    total_events = len(events)
    total_alerts = len(alerts)
    critical = sum(a["severity"] == "Critical" for a in alerts)
    high = sum(a["severity"] == "High" for a in alerts)
    medium = sum(a["severity"] == "Medium" for a in alerts)
    open_incidents = sum(i["status"] == "Open" for i in incidents)

    conn.close()

    st.markdown("### Security Operations KPIs")

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Events", total_events)
    c2.metric("Security Alerts", total_alerts)
    c3.metric("Critical Alerts", critical)
    c4.metric("High Alerts", high)
    c5.metric("Open Incidents", open_incidents)

    st.divider()

    chart1, chart2 = st.columns(2)

    with chart1:
        st.subheader("Alert Severity Distribution")
        if not alert_df.empty:
            severity_data = alert_df["severity"].value_counts().reset_index()
            severity_data.columns = ["Severity", "Count"]
            fig = px.pie(
                severity_data,
                names="Severity",
                values="Count",
                hole=0.65,
                color="Severity",
                color_discrete_map={
                    "Critical": "#ef4444",
                    "High": "#f97316",
                    "Medium": "#eab308",
                    "Low": "#22c55e"
                }
            )
            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="#080d18",
                plot_bgcolor="#080d18"
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No security alerts recorded.")

    with chart2:
        st.subheader("Incident Risk Monitoring")
        if not incident_df.empty:
            risk_data = incident_df["risk_level"].value_counts().reset_index()
            risk_data.columns = ["Risk Level", "Incidents"]
            fig = px.bar(
                risk_data,
                x="Risk Level",
                y="Incidents",
                color="Risk Level",
                color_discrete_map={
                    "Critical": "#ef4444",
                    "High": "#f97316",
                    "Medium": "#eab308",
                    "Low": "#22c55e"
                }
            )
            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="#080d18",
                plot_bgcolor="#080d18",
                showlegend=False
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No correlated incidents available.")

    st.divider()

    st.subheader("Recent Security Alerts")
    if not alert_df.empty:
        columns = [
            "id", "title", "severity", "source_ip",
            "rule_name", "status", "created_at"
        ]
        st.dataframe(
            alert_df[columns],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No security alerts detected.")

    st.divider()

    st.subheader("Incident Monitoring")
    if not incident_df.empty:
        columns = [
            "id", "title", "source_ip", "risk_score",
            "risk_level", "status", "last_seen"
        ]
        st.dataframe(
            incident_df[columns],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No correlated incidents detected.")

    st.caption(
        "CyberSentinel | SQLite-backed SOC monitoring | "
        "Alert and incident counts reflect stored database records."
    )

# ---------------- EVENT EXPLORER ----------------

elif page == "Event Explorer":

    st.subheader("Security Event Explorer")

    if not df.empty:

        search = st.text_input(
            "Search IP, event type or source"
        )

        severity_filter = st.multiselect(
            "Severity Filter",
            ["Critical", "High", "Medium", "Low"],
            default=["Critical", "High", "Medium", "Low"]
        )

        filtered = df[
            df["severity"].isin(severity_filter)
        ]

        if search:

            mask = filtered.astype(str).apply(
                lambda col: col.str.contains(
                    search,
                    case=False,
                    na=False
                )
            ).any(axis=1)

            filtered = filtered[mask]

        st.dataframe(
            filtered,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Download Event Report",
            filtered.to_csv(index=False),
            file_name="cybersentinel_report.csv",
            mime="text/csv"
        )

    else:
        st.info("No events available.")

# ---------------- EVENT SIMULATOR ----------------

elif page == "Event Simulator":

    st.subheader("Security Event Simulator")

    st.warning(
        "DEMO MODE: Events generated here are simulated. "
        "They do not represent actual attacks or AWS activity."
    )

    st.markdown("### Generate automatic test event")

    if st.button(
        "⚡ Generate Security Event",
        type="primary",
        use_container_width=True
    ):
        event = generate_event()
        result = record_event(event)
        st.success(
        f"Event #{result['event_id']} recorded. "
        f"Generated alerts: {len(result['alert_ids'])}"
        )

    st.divider()

    st.markdown("### Create custom test event")

    with st.form("custom_event_form"):

        event_type = st.selectbox(
            "Event Type",
            [
                "Multiple Failed Logins",
                "Suspicious Login",
                "Unusual Cloud Access",
                "Port Scan Simulation",
                "Normal DNS Request",
                "Unauthorized API Request"
            ]
        )

        source_ip = st.text_input(
            "Source IP",
            value="192.0.2.10"
        )

        source = st.selectbox(
            "Event Source",
            [
                "Authentication",
                "Cloud Simulation",
                "Network Simulation",
                "OSINT Simulation"
            ]
        )

        submitted = st.form_submit_button(
            "Submit Security Event"
        )

        if submitted:

            try:

                parsed_ip = ipaddress.ip_address(
                    source_ip.strip()
                )

                event = create_custom_event(
                    event_type,
                    str(parsed_ip),
                    source
                )

                event_id = insert_event(event)

                st.success(
                    f"Custom event #{event_id} recorded!"
                )

            except ValueError:

                st.error(
                    "Please enter a valid IP address."
                )

    st.divider()

    st.markdown("### Database Management")

    if st.button(
        "Clear All Demonstration Events",
        type="secondary"
    ):

        clear_events()

        st.success("Demonstration events cleared.")

        st.rerun()


# ---------------- OSINT INTELLIGENCE ----------------

elif page == "OSINT Intelligence":

    st.subheader("🌐 IP Threat Intelligence")

    st.caption(
        "Investigate public IP addresses using external threat intelligence."
    )

    st.info(
        "Live API mode | AbuseIPDB"
    )

    with st.form("ip_investigation_form"):

        target_ip = st.text_input(
            "Target IP Address",
            placeholder="Example: 8.8.8.8"
        )

        max_age = st.selectbox(
            "Report History",
            [30, 60, 90, 180, 365],
            index=2
        )

        investigate = st.form_submit_button(
            "🔍 Investigate IP",
            type="primary"
        )

    if investigate:

        try:

            with st.spinner(
                "Querying threat intelligence database..."
            ):

                result = investigate_ip(
                    target_ip,
                    max_age
                )

            st.session_state["osint_result"] = result

        except (ValueError, RuntimeError) as error:

            st.error(str(error))

    result = st.session_state.get("osint_result")

    if result:

        st.divider()

        st.markdown("### Investigation Results")

        if result["risk"] == "Critical":
            st.error("CRITICAL RISK DETECTED")

        elif result["risk"] == "High":
            st.warning("HIGH RISK DETECTED")

        elif result["risk"] == "Medium":
            st.warning("MEDIUM RISK")

        else:
            st.success("LOW ABUSE CONFIDENCE")

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Abuse Confidence",
            f'{result["score"]}%'
        )

        c2.metric(
            "Total Reports",
            result["total_reports"]
        )

        c3.metric(
            "Risk Classification",
            result["risk"]
        )

        st.progress(
            result["score"] / 100
        )

        st.markdown("### IP Information")

        details = {
            "IP Address": result["ip"],
            "Country Code": result["country"],
            "ISP": result["isp"],
            "Domain": result["domain"],
            "Usage Type": result["usage"],
            "Tor Exit Node": str(result["is_tor"]),
            "Last Reported": result["last_reported"] or "Unknown"
        }

        st.dataframe(
            pd.DataFrame(
                details.items(),
                columns=["Attribute", "Value"]
            ),
            hide_index=True,
            use_container_width=True
        )

        st.caption(
            "Source: AbuseIPDB. Risk classification uses "
            "CyberSentinel's configured thresholds."
        )


# ---------------- DOMAIN INTELLIGENCE ----------------

elif page == "Domain Intelligence":

    st.subheader("🔎 Domain Intelligence Center")

    st.caption(
        "DNS reconnaissance and domain infrastructure analysis."
    )

    with st.form("domain_form"):

        domain = st.text_input(
            "Target Domain",
            placeholder="example.com"
        )

        submitted = st.form_submit_button(
            "Investigate Domain",
            type="primary"
        )

    if submitted:

        try:

            with st.spinner("Resolving DNS records..."):

                dns_results = get_dns_records(domain)

            st.session_state["domain_result"] = {
                "domain": domain,
                "records": dns_results
            }

        except ValueError as error:

            st.error(str(error))

    domain_result = st.session_state.get(
        "domain_result"
    )

    if domain_result:

        st.divider()

        st.markdown(
            f'### Results: {domain_result["domain"]}'
        )

        records = domain_result["records"]

        a, b, c = st.columns(3)

        a.metric("IPv4 Records", len(records["A"]))
        b.metric("IPv6 Records", len(records["AAAA"]))
        c.metric("Mail Servers", len(records["MX"]))

        for record_type, values in records.items():

            with st.expander(
                f"{record_type} Records ({len(values)})",
                expanded=True
            ):

                if values:

                    for value in values:
                        st.code(value)

                else:
                    st.caption(
                        "No records returned."
                    )

        st.caption(
            "DNS results are point-in-time observations, "
            "not proof that a domain is malicious or safe."
        )


# ---------------- THREAT DETECTION ----------------

elif page == "Threat Detection":

    st.subheader("🚨 Security Incident Center")

    st.caption(
        "Automated event correlation and security alert management."
    )

    alerts = get_alerts()

    alert_df = pd.DataFrame(alerts)

    if not alert_df.empty:

        critical = sum(
            a["severity"] == "Critical"
            and a["status"] != "Resolved"
            for a in alerts
        )

        high = sum(
            a["severity"] == "High"
            and a["status"] != "Resolved"
            for a in alerts
        )

        open_count = sum(
            a["status"] == "Open"
            for a in alerts
        )

        c1, c2, c3 = st.columns(3)

        c1.metric("Critical Alerts", critical)
        c2.metric("High Alerts", high)
        c3.metric("Open Incidents", open_count)

        st.divider()

        st.markdown("### Detection Alerts")

        st.dataframe(
            alert_df.drop(
                columns=["fingerprint"],
                errors="ignore"
            ),
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        st.markdown("### Manage Incident")

        selectable_alerts = {
            f"#{a['id']} - {a['title']}": a["id"]
            for a in alerts
        }

        selected_label = st.selectbox(
            "Select incident",
            list(selectable_alerts.keys())
        )

        selected_id = selectable_alerts[selected_label]

        new_status = st.selectbox(
            "Update incident status",
            ["Open", "Investigating", "Resolved"]
        )

        if st.button(
            "Update Incident",
            type="primary"
        ):

            update_alert_status(
                selected_id,
                new_status
            )

            st.success("Incident status updated.")

            st.rerun()

    else:

        st.info(
            "No security alerts yet. "
            "Generate events in Event Simulator to test detection rules."
        )

    st.divider()

    st.markdown("### Active Detection Rules")

    rules = pd.DataFrame([
        {
            "Rule": "Brute Force Detection",
            "Condition": "5 failed logins within 5 minutes",
            "Severity": "High"
        },
        {
            "Rule": "Critical Event Detection",
            "Condition": "Critical severity event",
            "Severity": "Critical"
        },
        {
            "Rule": "API Security Detection",
            "Condition": "Unauthorized API request",
            "Severity": "Critical"
        },
        {
            "Rule": "Cloud Anomaly Detection",
            "Condition": "Unusual cloud access",
            "Severity": "High"
        }
    ])

    st.dataframe(
        rules,
        use_container_width=True,
        hide_index=True
    )


# ---------------- AWS CLOUD MONITORING ----------------

elif page == "AWS Cloud Monitoring":

    st.subheader("☁️ AWS Cloud Security Monitoring")

    st.caption(
        "Live AWS CloudTrail events stored in DynamoDB."
    )

    if st.button("Refresh AWS Events"):
        st.rerun()

    result = get_aws_events(limit=100)

    if not result["success"]:

        st.error(
            f"AWS connection error: {result['error']}"
        )

    else:

        events = result["events"]

        # Run detection against retrieved AWS records
        detection_result = analyze_new_aws_events(limit=100)

        if detection_result["success"]:

            new_alert_ids = detection_result["alerts"]

            st.info(
                f"New AWS events processed: "
                f"{detection_result['processed']}"
            )

            if new_alert_ids:
                st.warning(
                    f"{len(new_alert_ids)} new AWS security alert(s) generated."
                )

        else:
            st.error(
                f"AWS detection error: {detection_result['error']}"
            )

        if new_alert_ids:
            st.warning(
                f"{len(new_alert_ids)} new AWS security alert(s) generated."
            )

        st.success(
            f"AWS DynamoDB connected | "
            f"{result['count']} records retrieved"
        )

        if events:

            df = pd.DataFrame(events)

            critical_count = sum(
                e.get("severity") == "Critical"
                for e in events
            )

            high_count = sum(
                e.get("severity") == "High"
                for e in events
            )

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "AWS Events",
                result["count"]
            )

            col2.metric(
                "High Severity",
                high_count
            )

            col3.metric(
                "Critical Severity",
                critical_count
            )

            st.divider()

            st.markdown("### AWS Event Explorer")

            severity_options = [
                "All",
                "Low",
                "High",
                "Critical"
            ]

            selected_severity = st.selectbox(
                "Filter by severity",
                severity_options
            )

            if selected_severity != "All":

                df = df[
                    df["severity"] == selected_severity
                ]

            display_columns = [
                "timestamp",
                "eventName",
                "eventSource",
                "sourceIPAddress",
                "awsRegion",
                "severity",
                "userArn"
            ]

            available_columns = [
                c for c in display_columns
                if c in df.columns
            ]

            st.dataframe(
                df[available_columns],
                use_container_width=True,
                hide_index=True
            )

            st.download_button(
                "Download AWS Events CSV",
                df.to_csv(index=False),
                file_name="cybersentinel_aws_events.csv",
                mime="text/csv"
            )

        else:

            st.info(
                "No AWS events found yet. "
                "Check CloudTrail and DynamoDB."
            )

        st.divider()

        st.markdown("### AWS Security Incidents")

        all_alerts = get_alerts()

        aws_alerts = [
           alert for alert in all_alerts
           if alert["rule_name"].startswith("AWS - ")
        ]

        if aws_alerts:

            aws_alert_df = pd.DataFrame(aws_alerts)

            st.dataframe(
                aws_alert_df.drop(
                    columns=["fingerprint"],
                    errors="ignore"
                ),
                use_container_width=True,
                hide_index=True
            )

        else:

            st.info(
                "No AWS security incidents detected yet."
        )
# ---------------- SYSTEM INFORMATION ----------------

elif page == "System Information":

    st.subheader("System Information")

    st.write("Platform: CyberSentinel")

    st.write("Application: Streamlit")

    st.write("Database: SQLite")

    st.write("Environment: Kali Linux")

    st.write("Monitoring: Automatic refresh")

    st.write("Event count:", get_event_count())

    st.write("Data mode: Simulated demonstration events")

# ---------------- FOOTER ----------------

st.divider()

st.caption(
    "CyberSentinel v2.0 | "
    "Real-Time SOC Monitoring Engine"
)

st.caption(
    "Simulation environment | "
    "No real attacks are performed"
)
