
from src.database import save_alerts


def process_alerts(alerts):

    if not alerts:
        print("\nNo suspicious activity detected.")
        return []

    print("\nSECURITY ALERTS")
    print("=" * 50)

    new_alerts = save_alerts(alerts)

    for alert in new_alerts:

        print("\nAlert Type:", alert["alert_type"])
        print("IP Address:", alert["ip_address"])
        print("Description:", alert["description"])
        print("Severity:", alert["severity"])
        print("Timestamp:", alert["timestamp"])
        print("Status:", alert["status"])

        print("-" * 50)

    print("\nTotal detections:", len(alerts))
    print("New alerts saved:", len(new_alerts))

    return new_alerts
