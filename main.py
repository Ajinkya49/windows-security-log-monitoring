
from src.collector import collect_windows_events

from src.parser import parse_events

from src.database import (
    initialize_database,
    save_events,
    get_all_events_as_dicts,
    get_all_alerts
)

from src.detector import detect_threats

from src.alert_manager import process_alerts

from src.mail_alert import send_all_alerts


def main():

    print("\n")
    print("=" * 55)
    print("       SECURITY LOG MONITORING AND ALERT SYSTEM")
    print("=" * 55)

    # STEP 1: Initialize database

    print("\n[1] Initializing database...")

    initialize_database()

    # STEP 2: Collect Windows security logs

    print("\n[2] Collecting Windows security logs...")

    xml_logs = collect_windows_events(500)

    print("Logs collected:", len(xml_logs))

    # STEP 3: Parse collected logs

    print("\n[3] Parsing security events...")

    events = parse_events(xml_logs)

    print("Events parsed:", len(events))

    # STEP 4: Save events

    print("\n[4] Saving events to database...")

    save_events(events)

    # STEP 5: Load stored events

    print("\n[5] Loading stored security events...")

    stored_events = get_all_events_as_dicts()

    print("Total stored events:", len(stored_events))

    # STEP 6: Detect threats

    print("\n[6] Running threat detection...")

    detected_alerts = detect_threats(stored_events)

    print("Detections across stored history:", len(detected_alerts))

    # STEP 7: Process and save alerts

    print("\n[7] Processing security alerts...")

    new_alerts = process_alerts(detected_alerts)

    # STEP 8: Send email notifications

    print("\n[8] Sending email notifications...")

    send_all_alerts(new_alerts)

    # STEP 9: Display alert history

    print("\n[9] SECURITY ALERT HISTORY")

    print("=" * 55)

    alert_history = get_all_alerts()

    if not alert_history:

        print("No alerts stored.")

    for alert in alert_history[:10]:

        print("\nAlert ID:", alert[0])
        print("Alert Type:", alert[2])
        print("IP Address:", alert[3])
        print("Description:", alert[4])
        print("Severity:", alert[5])
        print("Timestamp:", alert[6])
        print("Status:", alert[7])

    print("\n")
    print("=" * 55)
    print("       PHASE 2 EXECUTION COMPLETED")
    print("=" * 55)


if __name__ == "__main__":

    try:

        main()

    except Exception as error:

        print("\nSYSTEM ERROR:", error)
        raise SystemExit(1)
