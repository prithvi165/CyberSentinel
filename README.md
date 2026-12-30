# CyberSentinel

## Unified Cloud Security & Threat Intelligence Platform

CyberSentinel is a Python-based SOC platform for security monitoring, threat detection, OSINT investigation and cloud security analysis.

## Features
- SOC Overview Dashboard
- Security Event Monitoring
- Automated Threat Detection
- OSINT and DNS Investigation
- AWS Cloud Security Monitoring
- Incident Correlation and Risk Scoring
- MITRE ATT&CK Mapping
- Interactive Streamlit Dashboard

## Technology Stack
- Python, Streamlit, SQLite
- Amazon Web Services: CloudTrail, EventBridge, Lambda, DynamoDB
- AbuseIPDB, Plotly, Pandas

## Architecture
AWS CloudTrail -> EventBridge -> Lambda -> DynamoDB -> Threat Detection -> SQLite -> SOC Dashboard

Local Security Events and OSINT Intelligence also feed the detection engine.

## Installation
```bash
git clone https://github.com/prithvi165/CyberSentinel.git
cd CyberSentinel
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

## Security
Never publish AWS credentials, API keys, private keys or `.env` files.

## Project Status
Core SOC modules and AWS integration components have been implemented. End-to-end AWS event delivery still requires verification.

## Author
Prithvi Kumawat

GitHub: https://github.com/prithvi165
