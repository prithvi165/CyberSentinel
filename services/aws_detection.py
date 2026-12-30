
from services.database import insert_alert


# AWS management operations requiring review
IAM_EVENTS = {
    "CreateAccessKey",
    "DeleteAccessKey",
    "AttachUserPolicy",
    "PutUserPolicy",
    "UpdateAssumeRolePolicy",
    "CreateLoginProfile"
}

CRITICAL_EVENTS = {
    "StopLogging",
    "DeleteTrail"
}

SECURITY_GROUP_EVENTS = {
    "AuthorizeSecurityGroupIngress",
    "RevokeSecurityGroupIngress"
}


def analyze_aws_event(event):

    event_name = event.get("eventName", "Unknown")
    event_source = event.get("eventSource", "Unknown")
    error_code = event.get("errorCode", "")
    source_ip = event.get("sourceIPAddress", "Unknown")
    event_id = event.get("eventId")

    alerts = []

    def add_alert(title, severity, description, rule):

        if not event_id:
            return

        alert = {
            "fingerprint": f"aws:{event_id}:{rule}",
            "title": title,
            "severity": severity,
            "source_ip": source_ip,
            "description": description,
            "rule_name": f"AWS - {rule}"
        }

        alert_id = insert_alert(alert)

        if alert_id is not None:
            alerts.append(alert_id)

    # RULE 1: Failed AWS API operation

    if error_code:

        add_alert(
            "Failed AWS API Operation",
            "High",
            f"AWS operation {event_name} failed. "
            f"Error: {error_code}",
            "API Failure Detection"
        )

    # RULE 2: Critical CloudTrail changes

    if (
        event_source == "cloudtrail.amazonaws.com"
        and event_name in CRITICAL_EVENTS
    ):

        add_alert(
            "Critical CloudTrail Configuration Change",
            "Critical",
            f"CloudTrail operation {event_name} detected. "
            "Verify that audit logging remains enabled.",
            "CloudTrail Protection"
        )

    # RULE 3: Sensitive IAM activity

    if (
        event_source == "iam.amazonaws.com"
        and event_name in IAM_EVENTS
    ):

        add_alert(
            "Sensitive IAM Activity",
            "High",
            f"IAM operation {event_name} detected. "
            "Review the actor and authorization.",
            "IAM Security Detection"
        )

    # RULE 4: Security group changes

    if (
        event_source == "ec2.amazonaws.com"
        and event_name in SECURITY_GROUP_EVENTS
    ):

        add_alert(
            "Security Group Configuration Changed",
            "High",
            f"{event_name} detected. "
            "Review affected rules and network exposure.",
            "Network Security Detection"
        )

    # RULE 5: Failed console login

    login_status = event.get("consoleLoginStatus", "")

    if (
        event_name == "ConsoleLogin"
        and (
            error_code
            or login_status.lower() == "failure"
        )
    ):

        add_alert(
            "Failed AWS Console Login",
            "High",
            "A failed AWS console login was recorded. "
            "Review the source IP and identity.",
            "Console Login Detection"
        )

    return alerts


def analyze_aws_events(events):

    generated = []

    for event in events:

        try:
            generated.extend(
                analyze_aws_event(event)
            )

        except Exception as error:
            print(
                f"AWS detection error: {error}"
            )

    return generated
