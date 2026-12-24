
import smtplib
import ssl

from email.message import EmailMessage

from config.settings import (
    ENABLE_EMAIL_ALERTS,
    SMTP_SERVER,
    SMTP_PORT,
    SENDER_EMAIL,
    SENDER_PASSWORD,
    RECEIVER_EMAIL
)


def send_email_alert(alert: dict) -> bool:
    """Accept one detector alert. Return True only when SMTP accepts the message."""

    if not ENABLE_EMAIL_ALERTS:
        print("Email alerts are disabled.")
        return False

    if not all([
        SENDER_EMAIL,
        SENDER_PASSWORD,
        RECEIVER_EMAIL
    ]):
        print("Email configuration is incomplete.")
        return False

    message = EmailMessage()

    message["Subject"] = (
        f'{alert["severity"]} Security Alert: '
        f'{alert["alert_type"]}'
    )

    message["From"] = SENDER_EMAIL

    message["To"] = RECEIVER_EMAIL

    message.set_content(f"""
SECURITY ALERT

Alert Type: {alert["alert_type"]}

IP Address: {alert["ip_address"] or "Unavailable"}
Target account: {alert.get("account") or "Unavailable"}

Description: {alert["description"]}

Severity: {alert["severity"]}

Timestamp: {alert["timestamp"]}

Status: {alert["status"]}

Please investigate this activity.
""")

    try:

        with smtplib.SMTP(
            SMTP_SERVER,
            SMTP_PORT,
            timeout=20
        ) as server:

            server.starttls(context=ssl.create_default_context())

            server.login(
                SENDER_EMAIL,
                SENDER_PASSWORD
            )

            server.send_message(message)

        print("Email alert sent successfully!")

        return True

    except (smtplib.SMTPException, OSError) as error:

        print("Email sending failed:", error)

        return False


def send_all_alerts(alerts):

    for alert in alerts:

        if alert["severity"] in ("HIGH", "CRITICAL"):

            send_email_alert(alert)
