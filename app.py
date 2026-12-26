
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
    clear_events
)

from modules.event_engine import (
    generate_event,
    create_custom_event
)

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
            "System Information"
        ]
    )

    st.divider()

    st.markdown("### SYSTEM STATUS")

    st.success("● Application Online")

    st.info("● SQLite Connected")

    st.warning("● Simulation Mode")

    st.caption("Version 2.0")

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

    st.subheader("Security Overview")

    total = len(events)

    critical = sum(
        e["severity"] == "Critical" for e in events
    )

    high = sum(
        e["severity"] == "High" for e in events
    )

    medium = sum(
        e["severity"] == "Medium" for e in events
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Events", total)
    c2.metric("Critical Alerts", critical)
    c3.metric("High Alerts", high)
    c4.metric("Medium Alerts", medium)

    st.divider()

    chart1, chart2 = st.columns(2)

    with chart1:

        st.subheader("Threat Severity")

        if not df.empty:

            severity_data = (
                df["severity"]
                .value_counts()
                .reset_index()
            )

            severity_data.columns = [
                "Severity", "Count"
            ]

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

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        else:
            st.info("No events available yet.")

    with chart2:

        st.subheader("Event Sources")

        if not df.empty:

            source_data = (
                df["source"]
                .value_counts()
                .reset_index()
            )

            source_data.columns = [
                "Source", "Count"
            ]

            fig = px.bar(
                source_data,
                x="Source",
                y="Count",
                color="Source"
            )

            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="#080d18",
                plot_bgcolor="#080d18",
                showlegend=False
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        else:
            st.info("Waiting for incoming events.")

    st.divider()

    st.subheader("Recent Security Events")

    if not df.empty:

        display_df = df.drop(
            columns=["id"],
            errors="ignore"
        )

        st.dataframe(
            display_df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info(
            "No security events detected. "
            "Open Event Simulator to generate test events."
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

        event_id = insert_event(event)

        st.success(
            f"Event #{event_id} successfully recorded!"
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
