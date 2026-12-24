"""Prefer source IP, then target account, then an individual unassigned record."""
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import ipaddress

from config.settings import (
    FAILED_LOGIN_THRESHOLD,
    CRITICAL_LOGIN_THRESHOLD,
    TIME_WINDOW_MINUTES,
)


def parse_timestamp(value):
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError, TypeError):
        return None
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def normalize_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        return None
    return str(address)


def identity(value):
    text = str(value or "").strip().casefold()
    return None if text in {"", "-", "unknown", "n/a", "s-1-0-0"} else text


def failure_key(event):
    raw = event.get("ip_address")
    ip = normalize_ip(raw)
    if ip:
        return ("ip", ip)
    if identity(raw) and raw not in ("0.0.0.0", "::"):
        return None  # Preserve filtering of loopback, multicast and malformed IPs.
    account = identity(event.get("username"))
    if account:
        return ("account", account)
    record = str(event.get("record_id") or "")
    return ("record", record) if record and record != "0" else None


def _alert(key, count, timestamp):
    kind, value = key
    if count >= CRITICAL_LOGIN_THRESHOLD:
        severity = "CRITICAL"
    elif count >= FAILED_LOGIN_THRESHOLD:
        severity = "HIGH"
    else:
        severity = "LOW"
    alert_type = "FAILED_LOGIN" if severity == "LOW" else "BRUTE_FORCE_ATTEMPT"
    source = f"from IP {value}"
    if kind == "account":
        alert_type = "ACCOUNT_" + alert_type
        source = f"for account {value} (source IP unavailable)"
    description = (f"{count} failed login attempt{'s' if count != 1 else ''} "
                   f"{source} within {TIME_WINDOW_MINUTES} minutes.")
    if kind == "record":
        alert_type = "UNATTRIBUTED_FAILED_LOGIN"
        description = f"Failed login in record {value}. Target account and source IP unavailable."
    return {
        "alert_type": alert_type,
        "ip_address": value if kind == "ip" else None,
        "account": value if kind == "account" else None,
        "record_id": value if kind == "record" else None,
        "description": description,
        "severity": severity,
        "timestamp": timestamp.isoformat(),
        "status": "UNRESOLVED",
    }


def detect_threats(events):
    """Report each source's peak rolling count per burst, including the boundary."""
    failures = defaultdict(list)
    for event in events:
        if event.get("event_id") != 4625:
            continue
        key = failure_key(event)
        timestamp = parse_timestamp(event.get("timestamp"))
        if key and timestamp:
            if key[0] == "record" and key in failures:
                continue
            failures[key].append(timestamp)

    alerts = []
    window = timedelta(minutes=TIME_WINDOW_MINUTES)
    for key, timestamps in failures.items():
        recent = deque()
        peak = 0
        for timestamp in sorted(timestamps):
            while recent and timestamp - recent[0] > window:
                recent.popleft()
            # A quiet period longer than the window starts a new incident.
            if not recent and peak:
                alerts.append(_alert(key, peak, peak_time))
                peak = 0
            recent.append(timestamp)
            if len(recent) > peak:
                peak = len(recent)
                peak_time = timestamp
        alerts.append(_alert(key, peak, peak_time))
    return alerts
