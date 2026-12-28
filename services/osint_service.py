
import os
import ipaddress
import requests

from dotenv import load_dotenv

load_dotenv()

API_URL = "https://api.abuseipdb.com/api/v2/check"


def validate_public_ip(ip):

    try:
        address = ipaddress.ip_address(ip.strip())

        if not address.is_global:
            raise ValueError(
                "Only globally routable public IP addresses are supported."
            )

        return str(address)

    except ValueError:
        raise ValueError(
            "Enter a valid globally routable public IP address."
        )


def investigate_ip(ip, max_age=90):

    ip = validate_public_ip(ip)

    api_key = os.getenv("ABUSEIPDB_API_KEY")

    if not api_key:
        raise RuntimeError(
            "AbuseIPDB API key is not configured."
        )

    headers = {
        "Key": api_key,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": max_age
    }

    try:

        response = requests.get(
            API_URL,
            headers=headers,
            params=params,
            timeout=15
        )

        if response.status_code == 401:
            raise RuntimeError("Invalid API key.")

        if response.status_code == 429:
            raise RuntimeError(
                "API rate limit reached. Try again later."
            )

        response.raise_for_status()

        result = response.json()

        if "data" not in result:
            raise RuntimeError(
                "Unexpected API response."
            )

        data = result["data"]

        score = data.get("abuseConfidenceScore", 0)

        if score >= 75:
            risk = "Critical"
        elif score >= 50:
            risk = "High"
        elif score >= 25:
            risk = "Medium"
        else:
            risk = "Low"

        return {
            "ip": data.get("ipAddress"),
            "score": score,
            "risk": risk,
            "country": data.get("countryCode") or "Unknown",
            "isp": data.get("isp") or "Unknown",
            "domain": data.get("domain") or "Unknown",
            "usage": data.get("usageType") or "Unknown",
            "total_reports": data.get("totalReports", 0),
            "last_reported": data.get("lastReportedAt"),
            "is_tor": data.get("isTor", False),
            "is_public": data.get("isPublic", False)
        }

    except requests.Timeout:
        raise RuntimeError("The intelligence API timed out.")

    except requests.RequestException as error:
        raise RuntimeError(
            f"Intelligence API request failed: {error}"
        )
