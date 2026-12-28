
from datetime import datetime, timezone, timedelta

from services.database import (
    get_events,
    insert_alert
)


FAILED_LOGIN_RULE = {
    "name": "Brute Force Detection",
    "threshold": 5,
    "window_minutes": 5
}


def parse_timestamp(value):

    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

    except (ValueError, TypeError):
        return None


def analyze_event(event_id):

    events = get_events(limit=1000)

    current = next(
        (e for e in events if e["id"] == event_id),
        None
    )

    if not current:
        return []

    generated_alerts = []

    event_type = current["event_type"]
    severity = current["severity"]
    source_ip = current["source_ip"]

    # RULE 1: Brute-force detection

    if event_type == "Multiple Failed Logins":

        current_time = parse_timestamp(
            current["timestamp"]
        )

        if current_time:

            window_start = current_time - timedelta(
                minutes=FAILED_LOGIN_RULE["window_minutes"]
            )

            matching_events = []

            for event in events:

                event_time = parse_timestamp(
                    event["timestamp"]
                )

                if (
                    event["source_ip"] == source_ip
                    and event["event_type"] == "Multiple Failed Logins"
                    and event_time is not None
                    and window_start <= event_time <= current_time
                ):
                    matching_events.append(event)

            if len(matching_events) >= FAILED_LOGIN_RULE["threshold"]:

                bucket = int(current_time.timestamp()) // 300

                alert = {
                    "fingerprint": f"bruteforce:{source_ip}:{bucket}",
                    "title": "Possible Brute Force Activity",
                    "severity": "High",
                    "source_ip": source_ip,
                    "description": (
                        f"{len(matching_events)} failed login "
                        f"events detected from {source_ip} "
                        f"within five minutes."
                    ),
                    "rule_name": "Brute Force Detection"
                }

                generated_alerts.append(
                    insert_alert(alert)
                )

    # RULE 2: Critical security event

    if severity == "Critical":

        alert = {
            "fingerprint": f"critical:{event_id}",
            "title": "Critical Security Event",
            "severity": "Critical",
            "source_ip": source_ip,
            "description": (
                f"Critical event detected: {event_type}"
            ),
            "rule_name": "Critical Event Detection"
        }

        generated_alerts.append(
            insert_alert(alert)
        )

    # RULE 3: Unauthorized API activity

    if event_type == "Unauthorized API Request":

        alert = {
            "fingerprint": f"api:{event_id}",
            "title": "Unauthorized API Activity",
            "severity": "Critical",
            "source_ip": source_ip,
            "description": (
                "Unauthorized API request simulation detected."
            ),
            "rule_name": "API Security Detection"
        }

        generated_alerts.append(
            insert_alert(alert)
        )

    # RULE 4: Cloud anomaly

    if event_type == "Unusual Cloud Access":

        alert = {
            "fingerprint": f"cloud:{event_id}",
            "title": "Unusual Cloud Access",
            "severity": "High",
            "source_ip": source_ip,
            "description": (
                "Unusual cloud access activity requires investigation."
            ),
            "rule_name": "Cloud Anomaly Detection"
        }

        generated_alerts.append(
            insert_alert(alert)
        )

    return [
        alert_id
        for alert_id in generated_alerts
        if alert_id is not None
    ]


def record_event(event):

    event_id = insert_event(event)

    alert_ids = analyze_event(event_id)

    return {
        "event_id": event_id,
        "alert_ids": alert_ids
    }
