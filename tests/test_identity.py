import sys
import sqlite3
import tempfile
import unittest

from pathlib import Path
from datetime import datetime, timedelta
from contextlib import closing
from unittest.mock import patch

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent / "src")
)

import database
import detection

from ingestion import load_digital_events
from validation import validate_events


class TestIdentity(unittest.TestCase):

    def setUp(self):
        temp_dir = self.enterContext(
            tempfile.TemporaryDirectory()
        )

        self.db_path = Path(temp_dir) / "identity_test.db"

        self.enterContext(
            patch.object(database, "DB_PATH", self.db_path)
        )

        self.enterContext(
            patch.object(detection, "DB_PATH", self.db_path)
        )

        database.initialize_database()

    def create_digital_logs(self, accounts):
        source = self.db_path.parent / "digital_test.csv"

        lines = [
            "event_id,timestamp,account_id,"
            "facility_id,system,outcome"
        ]

        for i, account in enumerate(accounts):
            timestamp = (
                datetime(2026, 11, 27, 8, 0)
                + timedelta(seconds=i * 30)
            ).isoformat(sep=" ")

            lines.append(
                f"TEST-{i:04d},{timestamp},{account},"
                "FAC-001,Internal Portal,FAILURE"
            )

        source.write_text(
            "\n".join(lines),
            encoding="utf-8"
        )

        return source

    def test_dynamic_identity_registry(self):
        registry = self.db_path.parent / "registry.csv"

        registry.write_text(
            "account_id,employee_id\n"
            "acct-999,EMP-999\n",
            encoding="utf-8"
        )

        mapping = database.sync_identity_registry(
            registry
        )

        self.assertEqual(
            mapping["acct-999"],
            "EMP-999"
        )

        with closing(
            sqlite3.connect(self.db_path)
        ) as connection:

            result = connection.execute("""
                SELECT employee_id
                FROM digital_accounts
                WHERE account_id = ?
            """, ("acct-999",)).fetchone()

        self.assertEqual(result, ("EMP-999",))

    def test_unknown_account_detection(self):
        source = self.create_digital_logs(
            ["acct-999"] * 10
        )

        raw = load_digital_events(source, {})
        valid, rejected = validate_events(raw)

        self.assertEqual(len(valid), 10)
        self.assertEqual(len(rejected), 0)

        database.insert_events(valid)

        self.assertEqual(
            detection.detect_brute_force(),
            1
        )

        self.assertEqual(
            detection.detect_hybrid_correlation(),
            0
        )

        with closing(
            sqlite3.connect(self.db_path)
        ) as connection:

            identities = connection.execute("""
                SELECT DISTINCT employee_id, account_id
                FROM security_events
            """).fetchall()

        self.assertEqual(
            identities,
            [("UNRESOLVED:acct-999", "acct-999")]
        )

    def test_separate_digital_accounts(self):
        mapping = {
            "acct-003": "EMP-003",
            "admin-003": "EMP-003",
        }

        source = self.create_digital_logs(
            ["acct-003"] * 5 + ["admin-003"] * 5
        )

        raw = load_digital_events(source, mapping)
        valid, rejected = validate_events(raw)

        self.assertEqual(len(valid), 10)
        self.assertEqual(len(rejected), 0)

        database.insert_events(valid)

        self.assertEqual(
            detection.detect_brute_force(),
            0
        )


if __name__ == "__main__":
    unittest.main()