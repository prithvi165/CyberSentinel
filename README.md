# CyberSentinel
### Unified Cloud Security & Threat Intelligence Platform

CyberSentinel is a SOC-style security monitoring platform built with Python and Streamlit. It combines security event monitoring, threat detection, OSINT intelligence, AWS security integration, risk analysis and incident management.

## Key Features

- SOC Overview Dashboard
- Security Event Explorer
- Security Event Simulator
- OSINT and Domain Intelligence
- Threat Detection Engine
- AWS Cloud Monitoring
- Advanced SOC Analytics
- Threat Intelligence Analytics
- Incident Management
- MITRE ATT&CK technique mapping
- Alert correlation and risk scoring

## Technology Stack

| Category | Technologies |
|---|---|
| Programming | Python |
| Dashboard | Streamlit |
| Database | SQLite |
| Cloud | Amazon Web Services |
| AWS Services | CloudTrail, EventBridge, Lambda, DynamoDB |
| Threat Intelligence | AbuseIPDB |
| Data Analysis | Pandas, Plotly |
| Operating System | Kali Linux |

## Architecture

### Intended AWS Collection Flow

AWS CloudTrail → Amazon EventBridge → AWS Lambda → Amazon DynamoDB

### Local Security Monitoring Flow

Security Events / OSINT → Threat Detection Engine → SQLite → Streamlit SOC Dashboard

Additional architecture documentation:

- [Architecture Diagram](docs/architecture.mmd)
- [Project Documentation Guide](docs/PROJECT_GUIDE.md)

## Installation

Clone the repository:

~~~bash
git clone https://github.com/prithvi165/CyberSentinel.git
cd CyberSentinel
~~~

Create and activate a virtual environment:

~~~bash
python3 -m venv venv
source venv/bin/activate
~~~

Install dependencies:

~~~bash
pip install -r requirements.txt
~~~

Configure environment variables using `.env.example`.

Never upload real API keys, AWS credentials or secrets to GitHub.

## Run CyberSentinel

~~~bash
streamlit run app.py
~~~

Open the dashboard at:

`http://localhost:8501`

## AWS Integration Status

The project includes an AWS collection architecture using CloudTrail, EventBridge, Lambda and DynamoDB.

AWS resources have been configured, and CloudTrail event capture has been confirmed. However, end-to-end live event delivery from EventBridge through Lambda to DynamoDB has not yet been independently verified.

## Security and Testing Notes

- Simulated events are intended for controlled demonstrations.
- Synthetic IP addresses are test data, not real threat indicators.
- Detection risk scores are heuristic.
- Incident status updates do not automatically remediate AWS resources or block IP addresses.
- AWS permissions should follow least-privilege principles.

## Learning Outcomes

This project demonstrates practical work with:

- Cloud security monitoring
- AWS security services
- Security event analysis
- Threat detection and alert correlation
- OSINT integration
- Python automation
- SOC dashboard development
- Incident management

## Future Enhancements

- Complete and verify live AWS event delivery
- Add automated alert notifications
- Improve detection rules and correlation
- Add report export functionality
- Deploy the dashboard to a secure hosting environment

## Author

**Prithvi Kumawat**

- GitHub: [prithvi165](https://github.com/prithvi165)
- Repository: [CyberSentinel](https://github.com/prithvi165/CyberSentinel)
