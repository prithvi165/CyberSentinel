
from datetime import datetime, timezone
import random

# Reserved documentation IP addresses are used
# for safe demonstration events.

TEST_IPS = [
    "192.0.2.10",
    "198.51.100.25",
    "203.0.113.45",
    "192.0.2.50",
    "198.51.100.80"
]

EVENT_RULES = [
    {
        "event_type": "Multiple Failed Logins",
        "severity": "High",
        "source": "Authentication",
        "description": "Repeated failed login attempts detected."
    },
    {
        "event_type": "Suspicious Login",
        "severity": "Critical",
        "source": "Authentication",
        "description": "Simulated suspicious login activity."
    },
    {
        "event_type": "Unusual Cloud Access",
        "severity": "High",
        "source": "AWS Simulation",
        "description": "Unusual cloud resource access detected."
    },
    {
        "event_type": "Port Scan Simulation",
        "severity": "Medium",
        "source": "Network Simulation",
        "description": "Simulated network scanning activity."
    },
    {
        "event_type": "Normal DNS Request",
        "severity": "Low",
        "source": "Network",
        "description": "Normal DNS request recorded."
    },
    {
        "event_type": "Unauthorized API Request",
        "severity": "Critical",
        "source": "Cloud Simulation",
        "description": "Simulated unauthorized API request."
    }
]


def generate_event():

    rule = random.choice(EVENT_RULES)

    return {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "source_ip": random.choice(TEST_IPS),

        "event_type": rule["event_type"],

        "severity": rule["severity"],

        "source": rule["source"],

        "description": rule["description"],

        "status": "Open"
    }


def create_custom_event(event_type, source_ip, source):

    severity_rules = {
        "Multiple Failed Logins": "High",
        "Suspicious Login": "Critical",
        "Unusual Cloud Access": "High",
        "Port Scan Simulation": "Medium",
        "Normal DNS Request": "Low",
        "Unauthorized API Request": "Critical"
    }

    severity = severity_rules.get(event_type)

    if severity is None:
        raise ValueError("Unknown event type")

    return {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "source_ip": source_ip,

        "event_type": event_type,

        "severity": severity,

        "source": source,

        "description": "User-generated demonstration event.",

        "status": "Open"
    }
