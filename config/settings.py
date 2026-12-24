
import os

# Brute-force detection settings

FAILED_LOGIN_THRESHOLD = 5

CRITICAL_LOGIN_THRESHOLD = 10

TIME_WINDOW_MINUTES = 5

# Email alert settings

ENABLE_EMAIL_ALERTS = (
    os.getenv("ENABLE_EMAIL_ALERTS", "false").lower() == "true"
)

SMTP_SERVER = "smtp.gmail.com"

SMTP_PORT = 587

SENDER_EMAIL = os.getenv("SENDER_EMAIL", "")

SENDER_PASSWORD = os.getenv("SENDER_PASSWORD", "")

RECEIVER_EMAIL = os.getenv("RECEIVER_EMAIL", "")