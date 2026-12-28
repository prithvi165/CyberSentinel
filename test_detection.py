
from modules.threat_detection import record_event
from services.database import get_alerts

from datetime import datetime, timezone

test_ip = "192.0.2.99"

for i in range(5):

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": test_ip,
        "event_type": "Multiple Failed Logins",
        "severity": "High",
        "source": "Authentication Simulation",
        "description": "Controlled failed login test",
        "status": "Open"
    }

    result = record_event(event)

    print(
        f"Event {result['event_id']} recorded | "
        f"Alerts: {result['alert_ids']}"
    )

print("\nGenerated Alerts:")

for alert in get_alerts():
    if alert["source_ip"] == test_ip:
        print(alert["title"], alert["severity"])
