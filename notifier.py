import os
from twilio.rest import Client
from datetime import datetime

# -------------------------
# Config (from environment)
# -------------------------

TWILIO_ACCOUNT_SID = "ACf4c3ac7907399efd90edb81856639770"
TWILIO_AUTH_TOKEN = "ffa2d1bab18085c16a70b73c1f2e9ba0"
TWILIO_FROM_NUMBER = "+18508053496"  # e.g. "+1234567890"
ALERT_TO_NUMBER = "+919322476202"        # your phone number

if not all([TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER, ALERT_TO_NUMBER]):
    raise RuntimeError(
        "Twilio credentials not fully set. Please export:\n"
        "TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER, ALERT_TO_NUMBER"
    )

_client = Client(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)


# -------------------------
# Core sender
# -------------------------

def send_sms(message: str):
    """
    Send an SMS using Twilio.
    """
    try:
        msg = _client.messages.create(
            body=message,
            from_=TWILIO_FROM_NUMBER,
            to=ALERT_TO_NUMBER
        )
        print("[NOTIFIER] SMS sent, SID:", msg.sid)
        return True
    except Exception as e:
        print("[NOTIFIER] Failed to send SMS:", e)
        return False


# -------------------------
# High-level notifications
# -------------------------

def notify_new_templates(count: int):
    """
    Notify when new nuclei templates are added.
    """
    message = (
        "🆕 Task-Runner Update\n"
        f"New Nuclei templates added: {count}\n"
        "Auto scans will start shortly."
    )
    send_sms(message)


def notify_scan_started(target: str):
    """
    Notify when an auto scan starts for a target.
    """
    message = (
        "🚀 Task-Runner Scan Started\n"
        f"Target: {target}\n"
        f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    send_sms(message)


def notify_findings(target: str, scan_id: str, count: int, severities: list):
    """
    Notify when important findings (medium/high/critical) are found.
    """
    sev_str = ", ".join(sorted(set(severities)))

    message = (
        "🚨 Task-Runner ALERT\n"
        f"Target: {target}\n"
        f"Scan: {scan_id}\n"
        f"Findings: {count}\n"
        f"Severities: {sev_str}\n"
        f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    send_sms(message)


def notify_error(context: str, error: str):
    """
    Optional: notify when something breaks (crashes, failures, etc.)
    """
    message = (
        "❌ Task-Runner ERROR\n"
        f"Context: {context}\n"
        f"Error: {error}\n"
        f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    send_sms(message)


def notify_info(message: str):
    """
    Generic info notification.
    """
    msg = (
        "ℹ️ Task-Runner INFO\n"
        f"{message}\n"
        f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    send_sms(msg)



