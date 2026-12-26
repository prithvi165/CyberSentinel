
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import random

# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="CyberSentinel | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ---------------- DEMO DATA ----------------

random.seed(42)

events = [
    {
        "Time": "15:42:10",
        "Source IP": "185.220.101.45",
        "Event": "Suspicious Login",
        "Severity": "Critical",
        "Module": "Cloud Security",
        "Status": "Investigating"
    },
    {
        "Time": "15:39:25",
        "Source IP": "103.25.45.12",
        "Event": "Multiple Failed Logins",
        "Severity": "High",
        "Module": "SOC",
        "Status": "Open"
    },
    {
        "Time": "15:35:18",
        "Source IP": "8.8.8.8",
        "Event": "DNS Request",
        "Severity": "Low",
        "Module": "Network",
        "Status": "Resolved"
    },
    {
        "Time": "15:29:44",
        "Source IP": "45.142.212.61",
        "Event": "Suspicious IP Activity",
        "Severity": "High",
        "Module": "OSINT",
        "Status": "Open"
    },
    {
        "Time": "15:21:09",
        "Source IP": "192.168.1.10",
        "Event": "Cloud Resource Access",
        "Severity": "Medium",
        "Module": "AWS",
        "Status": "Resolved"
    },
    {
        "Time": "15:18:30",
        "Source IP": "91.240.118.172",
        "Event": "Port Scan Simulation",
        "Severity": "Medium",
        "Module": "SOC",
        "Status": "Investigating"
    }
]

df = pd.DataFrame(events)

# ---------------- CUSTOM CSS ----------------

st.markdown("""
<style>

.stApp {
    background-color: #080d18;
    color: #e6edf7;
}

[data-testid="stSidebar"] {
    background-color: #0c1424;
    border-right: 1px solid #1e293b;
}

[data-testid="stMetric"] {
    background: #111c2e;
    border: 1px solid #23344e;
    padding: 18px;
    border-radius: 12px;
}

[data-testid="stMetricValue"] {
    color: #38bdf8;
}

h1, h2, h3 {
    color: #f1f5f9 !important;
}

p, label {
    color: #aab8cc;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #23344e;
    border-radius: 10px;
}

.status-card {
    background: #111c2e;
    border: 1px solid #23344e;
    border-radius: 12px;
    padding: 16px;
    margin-bottom: 12px;
}

.online {
    color: #22c55e;
    font-weight: bold;
}

.demo {
    background: #302512;
    color: #fbbf24;
    padding: 6px 12px;
    border-radius: 6px;
    font-size: 12px;
}

</style>
""", unsafe_allow_html=True)

# ---------------- SIDEBAR ----------------

with st.sidebar:

    st.markdown("# 🛡️ CyberSentinel")
    st.caption("UNIFIED SECURITY INTELLIGENCE")

    st.divider()

    page = st.radio(
        "NAVIGATION",
        [
            "SOC Overview",
            "Cloud Security",
            "OSINT Intelligence",
            "Threat Detection",
            "Event Explorer"
        ]
    )

    st.divider()

    st.markdown("### SYSTEM STATUS")

    st.markdown(
        '<div class="status-card">'
        '<span class="online">● Application Online</span><br><br>'
        '<span style="color:#fbbf24">● DEMO DATA MODE</span>'
        '</div>',
        unsafe_allow_html=True
    )

    st.caption("CyberSentinel v1.0.0")
    st.caption("Built with Python & Streamlit")

# ---------------- HEADER ----------------

col1, col2 = st.columns([3, 1])

with col1:
    st.markdown("# Cyber Security Operations Center")
    st.caption(
        "Unified Cloud Monitoring | OSINT | Threat Intelligence"
    )

with col2:
    st.markdown(
        '<div style="text-align:right">'
        '<span class="demo">DEMO MODE</span>'
        '</div>',
        unsafe_allow_html=True
    )

st.divider()

# ---------------- SOC OVERVIEW ----------------

if page == "SOC Overview":

    st.subheader("Security Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Events", "1,284", "+12.4%")
    c2.metric("Critical Alerts", "08", "+2")
    c3.metric("Active Threats", "14", "+4")
    c4.metric("Protected Assets", "24", "100%")

    st.markdown("### Threat Analytics")

    left, right = st.columns(2)

    with left:

        severity = pd.DataFrame({
            "Severity": ["Critical", "High", "Medium", "Low"],
            "Count": [8, 22, 35, 49]
        })

        fig = px.pie(
            severity,
            names="Severity",
            values="Count",
            hole=0.65,
            title="Threat Severity Distribution"
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="#080d18",
            plot_bgcolor="#080d18",
            font_color="#e6edf7"
        )

        st.plotly_chart(fig, use_container_width=True)

    with right:

        timeline = pd.DataFrame({
            "Hour": ["09:00", "10:00", "11:00",
                     "12:00", "13:00", "14:00"],
            "Events": [12, 24, 18, 35, 29, 46]
        })

        fig2 = px.area(
            timeline,
            x="Hour",
            y="Events",
            title="Security Events Timeline"
        )

        fig2.update_traces(
            line_color="#38bdf8",
            fillcolor="rgba(56,189,248,0.15)"
        )

        fig2.update_layout(
            template="plotly_dark",
            paper_bgcolor="#080d18",
            plot_bgcolor="#080d18"
        )

        st.plotly_chart(fig2, use_container_width=True)

    st.markdown("### Recent Security Events")

    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True
    )

# ---------------- CLOUD SECURITY ----------------

elif page == "Cloud Security":

    st.subheader("☁️ Cloud Security Monitoring")

    st.info(
        "AWS integration will be connected in Phase 5. "
        "The current metrics are demonstration data."
    )

    a, b, c = st.columns(3)

    a.metric("Cloud Resources", "24")
    b.metric("Security Events", "156")
    c.metric("IAM Alerts", "07")

    st.markdown("### AWS Monitoring Modules")

    st.markdown("""
    - AWS CloudTrail Activity
    - IAM Access Monitoring
    - S3 Bucket Security
    - Unauthorized API Activity
    - Security Configuration Checks
    """)

    st.dataframe(
        df[df["Module"].isin(["AWS", "Cloud Security"])],
        use_container_width=True,
        hide_index=True
    )

# ---------------- OSINT ----------------

elif page == "OSINT Intelligence":

    st.subheader("🌐 OSINT Intelligence Center")

    st.write(
        "Investigate IP addresses and collect threat intelligence."
    )

    ip = st.text_input(
        "Enter an IP address",
        placeholder="Example: 8.8.8.8"
    )

    if st.button("Investigate IP", type="primary"):

        import ipaddress

        try:
            parsed = ipaddress.ip_address(ip.strip())

            st.success("IP address format is valid.")

            st.write("IP Address:", str(parsed))
            st.write("IP Version:", parsed.version)
            st.write(
                "Address Type:",
                "Private" if parsed.is_private else "Public / Non-private"
            )

            st.info(
                "External IP reputation lookup will be "
                "implemented in a later phase."
            )

        except ValueError:
            st.error("Invalid IP address. Please try again.")

    st.markdown("### OSINT Capabilities")

    st.markdown("""
    - IP Reputation Analysis
    - Domain Investigation
    - DNS Intelligence
    - Threat Intelligence Lookup
    """)

# ---------------- THREAT DETECTION ----------------

elif page == "Threat Detection":

    st.subheader("🚨 Threat Detection Center")

    st.write("Detection rules and suspicious activity overview.")

    suspicious = df[
        df["Severity"].isin(["Critical", "High"])
    ]

    st.metric(
        "High Priority Events",
        len(suspicious)
    )

    st.dataframe(
        suspicious,
        use_container_width=True,
        hide_index=True
    )

    st.markdown("### Detection Rules")

    st.markdown("""
    1. Multiple failed login attempts
    2. Suspicious IP activity
    3. Unusual cloud access
    4. Unauthorized API calls
    5. Port scanning simulation
    """)

# ---------------- EVENT EXPLORER ----------------

elif page == "Event Explorer":

    st.subheader("📋 Security Event Explorer")

    search = st.text_input(
        "Search by IP, event or module"
    )

    severity_filter = st.multiselect(
        "Filter by Severity",
        ["Critical", "High", "Medium", "Low"],
        default=["Critical", "High", "Medium", "Low"]
    )

    filtered = df[
        df["Severity"].isin(severity_filter)
    ]

    if search:
        filtered = filtered[
            filtered.astype(str)
            .apply(
                lambda row: row.str.contains(
                    search,
                    case=False,
                    na=False
                ).any(),
                axis=1
            )
        ]

    st.dataframe(
        filtered,
        use_container_width=True,
        hide_index=True
    )

    csv = filtered.to_csv(index=False)

    st.download_button(
        "Download Security Events CSV",
        csv,
        file_name="cybersentinel_events.csv",
        mime="text/csv"
    )

# ---------------- FOOTER ----------------

st.divider()

st.caption(
    "CyberSentinel | Unified Cloud Security & Threat Intelligence Platform"
)

st.caption(
    "Phase 1 | Local Development | Demonstration Data"
)
