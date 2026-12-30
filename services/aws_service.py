
import os
import boto3
from services.database import (
    get_processed_aws_event_ids,
    mark_aws_event_processed
)
from services.aws_detection import analyze_aws_event
from botocore.exceptions import (
    ClientError,
    NoCredentialsError
)

AWS_REGION = os.getenv(
    "AWS_REGION",
    "ap-south-1"
)

TABLE_NAME = os.getenv(
    "AWS_TABLE_NAME",
    "CyberSentinelEvents"
)


def get_aws_events(limit=100):

    try:
        dynamodb = boto3.resource(
            "dynamodb",
            region_name=AWS_REGION
        )

        table = dynamodb.Table(TABLE_NAME)

        response = table.scan(
            Limit=limit
        )

        items = response.get("Items", [])

        while (
            "LastEvaluatedKey" in response
            and len(items) < limit
        ):
            remaining = limit - len(items)

            response = table.scan(
                Limit=remaining,
                ExclusiveStartKey=response[
                    "LastEvaluatedKey"
                ]
            )

            items.extend(response.get("Items", []))

        items.sort(
            key=lambda item: item.get("timestamp", ""),
            reverse=True
        )

        return {
            "success": True,
            "events": items,
            "count": len(items),
            "error": None
        }

    except NoCredentialsError:

        return {
            "success": False,
            "events": [],
            "count": 0,
            "error": "AWS credentials not configured."
        }

    except ClientError as error:

        return {
            "success": False,
            "events": [],
            "count": 0,
            "error": error.response[
                "Error"
            ].get("Message", "AWS request failed.")
        }

    except Exception as error:

        return {
            "success": False,
            "events": [],
            "count": 0,
            "error": str(error)
        }
def analyze_new_aws_events(limit=100):

    result = get_aws_events(limit=limit)

    if not result["success"]:
        return {
            "success": False,
            "processed": 0,
            "alerts": [],
            "error": result["error"]
        }

    processed_ids = get_processed_aws_event_ids()

    new_events = [
        event for event in result["events"]
        if event.get("eventId")
        and event["eventId"] not in processed_ids
    ]

    generated_alerts = []
    processed_count = 0

    for event in new_events:

        event_id = event["eventId"]

        try:
            alerts = analyze_aws_event(event)

            generated_alerts.extend(alerts)

            mark_aws_event_processed(event_id)

            processed_count += 1

        except Exception as error:
            print(
                f"Error processing AWS event {event_id}: {error}"
            )

    return {
        "success": True,
        "processed": processed_count,
        "alerts": generated_alerts,
        "error": None
    }
