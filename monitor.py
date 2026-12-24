"""Single-host Windows Security event poller. Run separately from Streamlit."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import sqlite3
import time

from src import database as db
from src.collector import collect_windows_events
from src.detector import detect_threats
from src.mail_alert import send_all_alerts
from src.parser import parse_events


def now():
    return datetime.now(timezone.utc).isoformat()


def poll(*, notify=True):
    with closing(db.get_connection()) as con:
        checkpoint = con.execute("SELECT checkpoint FROM monitor_state").fetchone()[0]
        try:
            logs = collect_windows_events(500, after=checkpoint)
            events = parse_events(logs)
            if len(events) != len(logs) or any(int(e["record_id"]) <= 0 for e in events):
                raise ValueError("Invalid event XML or record ID. Checkpoint retained.")
            new_alerts = []
            if events:
                db.save_events(events)
                checkpoint = max(int(e["record_id"]) for e in events)
            # Recover interrupted writes by replaying the batch before advancing.
            if any(e["event_id"] == 4625 for e in events) or checkpoint is None:
                con.row_factory = sqlite3.Row
                failures = con.execute("""SELECT timestamp, event_id, ip_address, username, record_id
                                          FROM security_events WHERE event_id=4625""")
                new_alerts = db.save_alerts(detect_threats(map(dict, failures)))
            stamp = now()
            with con:
                con.execute("""UPDATE monitor_state SET checkpoint=?, checked=?,
                               last_success=?, error=NULL""", (checkpoint, stamp, stamp))
        except (RuntimeError, ValueError, OSError, sqlite3.Error) as exc:
            with con:
                con.execute("UPDATE monitor_state SET checked=?, error=?", (now(), str(exc)))
            raise
    if notify:
        send_all_alerts(new_alerts)
    return len(events), len(new_alerts)


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true", help="Poll once and exit")
    parser.add_argument("--no-email", action="store_true", help="Collect and save alerts without SMTP")
    args = parser.parse_args()
    db.initialize_database()
    while True:
        try:
            count, alerts = poll(notify=not args.no_email)
            print(f"{now()} | {count} records read | {alerts} new alerts", flush=True)
        except (RuntimeError, ValueError, OSError, sqlite3.Error) as exc:
            print(f"{now()} | Collection error: {exc}", flush=True)
            if args.once:
                return 1
            count = 0
        if args.once:
            return 0
        time.sleep(1 if count == 500 else 10)


if __name__ == "__main__":
    try:
        raise SystemExit(run())
    except KeyboardInterrupt:
        print("Collector stopped.")
