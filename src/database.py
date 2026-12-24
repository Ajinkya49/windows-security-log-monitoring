
import sqlite3
import os
import hashlib


DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "database", "security.db")


def get_connection():

    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)

    connection = sqlite3.connect(DB_PATH)

    return connection


def initialize_database():

    connection = get_connection()

    cursor = connection.cursor()

    # Security events table

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (

            record_id TEXT PRIMARY KEY,
            timestamp TEXT,
            event_id INTEGER,
            event_type TEXT,
            username TEXT,
            ip_address TEXT,
            workstation TEXT

        )
    """)

    # Security alerts table

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (

            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT UNIQUE,
            alert_type TEXT,
            ip_address TEXT,
            description TEXT,
            severity TEXT,
            timestamp TEXT,
            status TEXT

        )
    """)

    columns = {row[1] for row in cursor.execute("PRAGMA table_info(security_alerts)")}
    for column in ("account", "record_id"):
        if column not in columns:
            cursor.execute(f"ALTER TABLE security_alerts ADD COLUMN {column} TEXT")
    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS monitor_state (
            id INTEGER PRIMARY KEY CHECK (id=1),
            checkpoint INTEGER,
            checked TEXT,
            last_success TEXT,
            error TEXT
        );
        INSERT OR IGNORE INTO monitor_state(id) VALUES(1);
        CREATE INDEX IF NOT EXISTS events_time ON security_events(timestamp);
        CREATE INDEX IF NOT EXISTS alerts_time ON security_alerts(timestamp);
        CREATE INDEX IF NOT EXISTS events_source ON security_events(ip_address, event_id);
    """)
    connection.commit()

    connection.close()



def save_events(events):

    connection = get_connection()

    cursor = connection.cursor()

    for event in events:

        cursor.execute("""
            INSERT OR IGNORE INTO security_events
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            event["record_id"],
            event["timestamp"],
            event["event_id"],
            event["event_type"],
            event["username"],
            event["ip_address"],
            event["workstation"]
        ))

    connection.commit()

    connection.close()

    print("Security events saved!")


def get_all_events():

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        SELECT *
        FROM security_events
        ORDER BY timestamp DESC
    """)

    rows = cursor.fetchall()

    connection.close()

    return rows


def get_all_events_as_dicts():

    connection = get_connection()

    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT *
        FROM security_events
        ORDER BY timestamp ASC
    """)

    rows = cursor.fetchall()

    results = [dict(row) for row in rows]

    connection.close()

    return results


def save_alerts(alerts):

    connection = get_connection()

    cursor = connection.cursor()

    saved_alerts = []

    for alert in alerts:

        fingerprint_data = "|".join([
            alert["alert_type"],
            alert["ip_address"] or alert.get("account") or str(alert["record_id"]),
            alert["severity"],
            alert["timestamp"]
        ])

        fingerprint = hashlib.sha256(
            fingerprint_data.encode("utf-8")
        ).hexdigest()

        cursor.execute("""
            INSERT OR IGNORE INTO security_alerts (
                fingerprint,
                alert_type,
                ip_address,
                description,
                severity,
                timestamp,
                status, account, record_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            fingerprint,
            alert["alert_type"],
            alert["ip_address"],
            alert["description"],
            alert["severity"],
            alert["timestamp"],
            alert["status"], alert.get("account"), alert.get("record_id")
        ))

        if cursor.rowcount == 1:
            saved_alerts.append(alert)

    connection.commit()

    connection.close()

    return saved_alerts


def get_all_alerts():

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        SELECT *
        FROM security_alerts
        ORDER BY alert_id DESC
    """)

    rows = cursor.fetchall()

    connection.close()

    return rows
