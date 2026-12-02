import sys
import sqlite3
import unittest
import tempfile
import io

from pathlib import Path
from datetime import datetime, timedelta
from contextlib import redirect_stdout, closing
from unittest.mock import patch

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent / "src")
)

import database
import detection

from pipeline import run_pipeline


class TestIntegration(unittest.TestCase):

    def setUp(self):
        temp_dir = self.enterContext(
            tempfile.TemporaryDirectory()
        )

        self.db_path = Path(temp_dir) / "test.db"

        self.enterContext(
            patch.object(database, "DB_PATH", self.db_path)
        )

        self.enterContext(
            patch.object(detection, "DB_PATH", self.db_path)
        )

        database.initialize_database()

        self.event_counter = 0

    def add_burst(
        self,
        count,
        event_type="CARD_SCAN",
        employee="EMP-003",
        facility="FAC-001",
        resource=None,
        start_minute=0,
        interval_seconds=60
    ):
        start = datetime(
            2026, 11, 27, 8, 0, 0
        ) + timedelta(minutes=start_minute)

        if resource is None:
            resource = (
                "Server Room"
                if event_type == "CARD_SCAN"
                else "Internal Portal"
            )

        events = []

        for index in range(count):
            self.event_counter += 1

            timestamp = start + timedelta(
                seconds=index * interval_seconds
            )

            events.append({
                "event_id": f"TEST-{self.event_counter:04d}",
                "timestamp": timestamp.isoformat(sep=" "),
                "employee_id": employee,
                "facility_id": facility,
                "access_point": resource,
                "event_type": event_type,
                "result": "DENIED",
                "restricted_area": 0,
            })

        database.insert_events(events)

    def query(self, sql, params=()):
        with closing(
            sqlite3.connect(self.db_path)
        ) as connection:
            return connection.execute(
                sql, params
            ).fetchall()

    def test_physical_threshold(self):
        self.add_burst(
            count=5,
            interval_seconds=150
        )

        created = detection.detect_repeated_access_denial()

        self.assertEqual(created, 1)

    def test_physical_below_threshold(self):
        self.add_burst(count=4)

        created = detection.detect_repeated_access_denial()

        self.assertEqual(created, 0)

    def test_physical_outside_time_window(self):
        self.add_burst(
            count=5,
            interval_seconds=151
        )

        created = detection.detect_repeated_access_denial()

        self.assertEqual(created, 0)

    def test_physical_different_employees(self):
        self.add_burst(
            count=4,
            employee="EMP-001"
        )

        self.add_burst(
            count=1,
            employee="EMP-002"
        )

        created = detection.detect_repeated_access_denial()

        self.assertEqual(created, 0)

    def test_digital_threshold(self):
        self.add_burst(
            count=10,
            event_type="LOGIN",
            interval_seconds=30
        )

        created = detection.detect_brute_force()

        self.assertEqual(created, 1)

    def test_digital_below_threshold(self):
        self.add_burst(
            count=9,
            event_type="LOGIN",
            interval_seconds=30
        )

        created = detection.detect_brute_force()

        self.assertEqual(created, 0)

    def test_hybrid_correlation(self):
        self.add_burst(count=5)

        self.add_burst(
            count=10,
            event_type="LOGIN",
            start_minute=15,
            interval_seconds=30
        )

        detection.detect_repeated_access_denial()
        detection.detect_brute_force()

        created = detection.detect_hybrid_correlation()

        self.assertEqual(created, 1)

        evidence = self.query("""
            SELECT COUNT(*)
            FROM alert_events ae
            JOIN security_alerts a
                ON ae.alert_id = a.alert_id
            WHERE a.rule_id = 'HYB-001'
        """)

        self.assertEqual(evidence[0][0], 15)

    def test_hybrid_outside_time_window(self):
        self.add_burst(count=5)

        self.add_burst(
            count=10,
            event_type="LOGIN",
            start_minute=60,
            interval_seconds=30
        )

        detection.detect_repeated_access_denial()
        detection.detect_brute_force()

        created = detection.detect_hybrid_correlation()

        self.assertEqual(created, 0)

    def test_hybrid_different_employees(self):
        self.add_burst(
            count=5,
            employee="EMP-001"
        )

        self.add_burst(
            count=10,
            event_type="LOGIN",
            employee="EMP-002",
            start_minute=15,
            interval_seconds=30
        )

        detection.detect_repeated_access_denial()
        detection.detect_brute_force()

        created = detection.detect_hybrid_correlation()

        self.assertEqual(created, 0)

    def test_hybrid_different_facilities(self):
        self.add_burst(
            count=5,
            facility="FAC-001"
        )

        self.add_burst(
            count=10,
            event_type="LOGIN",
            facility="FAC-002",
            start_minute=15,
            interval_seconds=30
        )

        detection.detect_repeated_access_denial()
        detection.detect_brute_force()

        created = detection.detect_hybrid_correlation()

        self.assertEqual(created, 0)

    def test_complete_pipeline_idempotency(self):
        with redirect_stdout(io.StringIO()):
            run_pipeline()

        self.assertEqual(database.count_events(), 29)

        first_alerts = self.query("""
            SELECT COUNT(*) FROM security_alerts
        """)

        self.assertEqual(first_alerts[0][0], 3)

        first_evidence = self.query("""
            SELECT COUNT(*) FROM alert_events
        """)

        self.assertEqual(first_evidence[0][0], 30)

        with redirect_stdout(io.StringIO()):
            run_pipeline()

        self.assertEqual(database.count_events(), 29)

        second_alerts = self.query("""
            SELECT COUNT(*) FROM security_alerts
        """)

        second_evidence = self.query("""
            SELECT COUNT(*) FROM alert_events
        """)

        self.assertEqual(first_alerts, second_alerts)
        self.assertEqual(first_evidence, second_evidence)


if __name__ == "__main__":
    unittest.main()