"""Send email notifications for saved security alerts."""

import smtplib
import ssl
from email.message import EmailMessage

from config import settings


def send_email_alert(
    ip_address: str,
    failed_attempts: int,
    severity: str,
    triggered_at: str,
) -> bool:
    if not settings.ENABLE_EMAIL_ALERTS:
        return False

    required = {
        "SENDER_EMAIL": settings.SENDER_EMAIL,
        "SENDER_PASSWORD": settings.SENDER_PASSWORD,
        "RECEIVER_EMAIL": settings.RECEIVER_EMAIL,
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        raise ValueError("Missing email settings: " + ", ".join(missing))

    message = EmailMessage()
    message["From"] = settings.SENDER_EMAIL
    message["To"] = settings.RECEIVER_EMAIL
    message["Subject"] = f"[{severity.upper()}] Repeated failed Windows logins"
    message.set_content(
        f"Source IP: {ip_address}\n"
        f"Failed logins: {failed_attempts}\n"
        f"Detection window: {settings.TIME_WINDOW_MINUTES} minutes\n"
        f"Severity: {severity.upper()}\n"
        f"Triggered at: {triggered_at}\n"
    )

    try:
        with smtplib.SMTP(
            settings.SMTP_SERVER, settings.SMTP_PORT, timeout=15
        ) as server:
            server.starttls(context=ssl.create_default_context())
            server.login(settings.SENDER_EMAIL, settings.SENDER_PASSWORD)
            server.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise RuntimeError(f"Email notification failed: {exc}") from exc

    return True