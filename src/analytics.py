"""Read a consistent snapshot and prepare safe, portable exports."""
from contextlib import closing
from datetime import datetime, timezone
from html import escape
import sqlite3
import pandas as pd
from src import database as db
from src.detector import failure_key
from config.settings import TIME_WINDOW_MINUTES


def snapshot(hours=None):
    with closing(db.get_connection()) as con:
        con.row_factory = sqlite3.Row
        con.execute("BEGIN")
        state = dict(con.execute("SELECT * FROM monitor_state").fetchone())
        frames = []
        for table in ("security_events", "security_alerts"):
            sql = f"SELECT * FROM {table}"
            args = ()
            if hours:
                sql += " WHERE julianday(timestamp) >= julianday('now', ?)"
                args = (f"-{hours} hours",)
            frame = pd.read_sql_query(sql, con, params=args)
            frame["timestamp"] = pd.to_datetime(frame.timestamp, utc=True, format="ISO8601",
                                                errors="coerce").dt.floor("us")
            frames.append(frame.sort_values("timestamp", ascending=False))
    return state, frames[0], frames[1].drop(columns="fingerprint")


def set_status(alert_id, status):
    if status not in ("UNRESOLVED", "RESOLVED"):
        raise ValueError("Unknown incident status")
    with closing(db.get_connection()) as con, con:
        con.execute("UPDATE security_alerts SET status=? WHERE alert_id=?", (status, int(alert_id)))


def evidence(alert):
    end = alert["timestamp"]
    start = end - pd.Timedelta(minutes=TIME_WINDOW_MINUTES)
    with closing(db.get_connection()) as con:
        rows = pd.read_sql_query(
            """SELECT record_id,timestamp,username,ip_address,workstation FROM security_events
               WHERE event_id=4625 AND julianday(timestamp) BETWEEN julianday(?) AND julianday(?)""",
            con, params=(start.isoformat(), end.isoformat()))
    rows["timestamp"] = pd.to_datetime(rows.timestamp, format="ISO8601", utc=True).dt.floor("us")
    if alert.get("record_id"):
        key = ("record", alert["record_id"])
    elif alert.get("account"):
        key = ("account", alert["account"])
    else:
        key = ("ip", alert["ip_address"])
    match = pd.Series([failure_key(row) == key for row in rows.to_dict("records")],
                      index=rows.index, dtype=bool)
    return rows[match & rows.timestamp.between(start, end)].sort_values("timestamp")


def csv_bytes(frame):
    def safe(value):
        if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value
        return value
    return frame.map(safe).to_csv(index=False).encode("utf-8-sig")


def report(alert, rows):
    title = f"Incident #{int(alert['alert_id'])}"
    fields = "".join(f"<dt>{key.replace('_',' ').title()}</dt><dd>{escape(str(alert[key]))}</dd>"
                     for key in ("timestamp", "severity", "status", "alert_type", "ip_address",
                                 "account", "record_id", "description") if alert.get(key))
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>{title}</title>
    <style>body{{font:15px/1.6 Arial;color:#18324a;margin:5% auto;max-width:980px}}
    h1,dt{{color:#08776e}}dt{{font-weight:bold}}dd{{margin:0 0 8px}}
    table{{width:100%;border-collapse:collapse;font-size:12px}}
    th,td{{padding:7px;border-bottom:1px solid #cfdce0;text-align:left;overflow-wrap:anywhere}}
    @page{{size:landscape;margin:15mm}}</style>
    <body>WINDOWS SECURITY &nbsp; / &nbsp; INCIDENT REPORT<h1>{title}</h1>
    <dl>{fields}</dl><h2>Failed logins in the {TIME_WINDOW_MINUTES}-minute window ({len(rows)})</h2>
    {rows.to_html(index=False, escape=True, border=0)}
    <p>Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')} · All times UTC</p>
    </body></html>"""
