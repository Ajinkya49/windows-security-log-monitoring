"""Offline Phase 2 checks. No live Windows collection, project DB writes or SMTP."""
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import main
from src import database, mail_alert
from src.detector import detect_threats
from src.parser import parse_events


def xml(index, seconds, ip="192.0.2.50", event_id=4625):
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    when = (start + timedelta(seconds=seconds)).isoformat()
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>{event_id}</EventID><EventRecordID>{index}</EventRecordID>
      <TimeCreated SystemTime="{when}"/></System>
      <EventData><Data Name="IpAddress">{ip}</Data>
      <Data Name="TargetUserName">synthetic</Data></EventData></Event>"""


def sample(count):
    return [xml(i, i * 20) for i in range(count)]


class DetectorTests(unittest.TestCase):
    def test_thresholds(self):
        for count, severity in [(1, "LOW"), (4, "LOW"), (5, "HIGH"),
                                (9, "HIGH"), (10, "CRITICAL")]:
            with self.subTest(count=count):
                alerts = detect_threats(parse_events(sample(count)[::-1]))
                self.assertEqual([a["severity"] for a in alerts], [severity])

    def test_rolling_boundary(self):
        for second, expected in [(300, "HIGH"), (301, "LOW")]:
            events = parse_events(sample(4) + [xml(4, second)])
            self.assertEqual(detect_threats(events)[0]["severity"], expected)

    def test_separate_incidents(self):
        logs = sample(10) + [xml(i + 10, 86400 + i) for i in range(5)]
        alerts = detect_threats(parse_events(logs))
        self.assertEqual([a["severity"] for a in alerts], ["CRITICAL", "HIGH"])

    def test_source_filtering(self):
        logs = sample(4) + [xml(4, 90, "192.0.2.51"), xml(5, 91, event_id=4624),
                            xml(6, 92, "-"), xml(7, 93, "::1"), "bad xml"]
        alerts = detect_threats(parse_events(logs))
        self.assertEqual([a["severity"] for a in alerts], ["LOW", "LOW", "LOW"])
        self.assertEqual(alerts[2]["account"], "synthetic")
        logs.append(xml(8, 94, "::ffff:192.0.2.50"))
        self.assertEqual(detect_threats(parse_events(logs))[0]["severity"], "HIGH")

    def test_account_thresholds(self):
        for n, expected in [(1, "LOW"), (5, "HIGH"), (10, "CRITICAL")]:
            logs = [xml(i, i, "-").replace("synthetic", "Alice" if i % 2 else "ALICE")
                    for i in range(n)]
            logs.append(xml(20, 1, "-").replace("synthetic", "Bob"))
            alerts = detect_threats(parse_events(logs))
            self.assertEqual([(a["account"], a["severity"]) for a in alerts],
                             [("alice", expected), ("bob", "LOW")])

    def test_domains_and_sid(self):
        logs = [xml(i, i, "-").replace("</EventData>",
                f'<Data Name="TargetDomainName">{domain}</Data></EventData>')
                for i, domain in enumerate(["A", "B"])]
        logs.append(xml(3, 3, "-").replace("synthetic", "-").replace(
            "</EventData>", '<Data Name="TargetUserSid">S-1-5-21-100</Data></EventData>'))
        self.assertEqual([a["account"] for a in detect_threats(parse_events(logs))],
                         [r"a\synthetic", r"b\synthetic", "s-1-5-21-100"])

    def test_disabled_email(self):
        alert = detect_threats(parse_events(sample(10)))[0]
        with patch.object(mail_alert, "ENABLE_EMAIL_ALERTS", False), patch("smtplib.SMTP") as smtp:
            self.assertIs(mail_alert.send_email_alert(alert), False)
            smtp.assert_not_called()

    def test_mock_email(self):
        with patch.multiple(mail_alert, ENABLE_EMAIL_ALERTS=True,
                            SENDER_EMAIL="test@example.org", SENDER_PASSWORD="fake",
                            RECEIVER_EMAIL="alerts@example.org"), patch("smtplib.SMTP") as smtp, redirect_stdout(io.StringIO()):
            server = smtp.return_value.__enter__.return_value
            for count in (1, 5, 10):
                mail_alert.send_all_alerts(detect_threats(parse_events(sample(count))))
            self.assertEqual(server.send_message.call_count, 2)
            self.assertEqual(server.starttls.call_count, 2)

    def test_sqlite_replay(self):
        with (tempfile.TemporaryDirectory() as folder,
              patch.object(database, "DB_PATH", str(Path(folder) / "test.db")),
              patch.object(main, "collect_windows_events", return_value=sample(10)),
              patch.object(mail_alert, "ENABLE_EMAIL_ALERTS", False),
              patch("smtplib.SMTP") as smtp,
              patch.object(mail_alert, "send_email_alert", wraps=mail_alert.send_email_alert) as send):
            for run in (1, 2):
                with redirect_stdout(io.StringIO()):
                    main.main()
                events = database.get_all_events_as_dicts()
                alerts = database.get_all_alerts()
                self.assertEqual(len(events), 10)
                self.assertEqual(len(alerts), 1)
                self.assertEqual(alerts[0][5], "CRITICAL")
                self.assertEqual(send.call_count, 1)
                smtp.assert_not_called()
                print(f"Run {run}: {len(events)} events, {len(alerts)} alert, SMTP calls: 0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
