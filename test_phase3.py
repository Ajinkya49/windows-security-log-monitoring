import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
import monitor
from src import analytics, database as db
from test_detector import xml


class PhaseThree(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(db, "DB_PATH", str(Path(folder) / "test.db")))
        self.send = self.enterContext(patch.object(monitor, "send_all_alerts"))
        self.collect = self.enterContext(patch.object(monitor, "collect_windows_events"))
        self.collect.return_value = [xml(i, i).replace("synthetic", "=1+1&lt;test&gt;")
                                     for i in range(1, 11)]
        db.initialize_database()

    def test_checkpoint_and_error_recovery(self):
        self.assertEqual(monitor.poll(), (10, 1))
        self.assertEqual(monitor.poll(), (10, 0))
        self.collect.assert_called_with(500, after=10)
        self.collect.side_effect = RuntimeError("Access denied")
        with self.assertRaises(RuntimeError):
            monitor.poll()
        state, events, alerts = analytics.snapshot()
        self.assertEqual((state["error"], state["checkpoint"]), ("Access denied", 10))
        self.assertEqual((len(events), len(alerts)), (10, 1))
        self.collect.side_effect = None
        self.collect.return_value = [xml(11, 600)]
        self.assertEqual(monitor.poll(), (1, 1))
        self.assertIsNone(analytics.snapshot()[0]["error"])

    def test_missing_ip_replay_and_evidence(self):
        self.collect.return_value = ([xml(i, i, "-") for i in range(1, 6)] +
            [xml(i, 5, "-").replace("synthetic", "-") for i in range(6, 16)] +
            [xml(16, 5)])
        self.assertEqual(monitor.poll(notify=False), (16, 12))
        self.assertEqual(monitor.poll(notify=False), (16, 0))
        self.send.assert_not_called()
        alerts = analytics.snapshot()[2]
        for _, alert in alerts.iterrows():
            rows = analytics.evidence(alert)
            if alert.account:
                self.assertEqual((alert.account, alert.severity, len(rows)), ("synthetic", "HIGH", 5))
            elif alert.record_id:
                self.assertEqual(alert.severity, "LOW")
                self.assertEqual(rows.record_id.tolist(), [alert.record_id])
            else:
                self.assertEqual(rows.record_id.tolist(), ["16"])

    def test_report(self):
        monitor.poll()
        _, events, alerts = analytics.snapshot()
        incident = alerts.iloc[0]
        rows = analytics.evidence(incident)
        self.assertEqual(len(rows), 10)
        self.assertIn(b"'=1+1", analytics.csv_bytes(events))
        self.assertIn("&lt;test&gt;", analytics.report(incident, rows))
        analytics.set_status(incident.alert_id, "RESOLVED")
        monitor.poll()
        self.assertEqual(analytics.snapshot()[2].iloc[0].status, "RESOLVED")

    def test_dashboard(self):
        app = AppTest.from_file("dashboard.py", default_timeout=45).run()
        self.assertFalse(app.exception)
        monitor.poll()
        app.run()
        self.assertFalse(app.exception)
        self.assertEqual(app.metric[0].value, "10")
        app.segmented_control[0].set_value("Event log").run()
        self.assertFalse(app.exception)
        app.text_input[0].set_value("missing").run()
        self.assertEqual(len(app.dataframe[0].value), 0)
        app.segmented_control[0].set_value("Incidents").run()
        self.assertFalse(app.exception)
        original = app.session_state["review_id"]
        self.collect.return_value = [xml(11, 600, "-")]
        monitor.poll()
        app.run()
        self.assertEqual(app.session_state["review_id"], original)
        app.button[0].click().run()
        statuses = analytics.snapshot()[2].set_index("alert_id").status
        self.assertEqual(statuses[original], "RESOLVED")
        self.assertEqual(statuses.iloc[0], "UNRESOLVED")
        app.button[0].click().run()
        self.assertEqual(analytics.snapshot()[2].set_index("alert_id").status[original], "UNRESOLVED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
