import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
from pathlib import Path

from src.door_detection import DoorSession, evaluate, policy_alert
from src.door_events import DoorEvent, store_event
from src.door_simulator import load_scenarios, simulate


class DoorLabTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "sentra.db"

    def test_equivalent_offsets_produce_same_id(self):
        local = DoorEvent.create("lab-door-01", "2026-11-23T10:10:00+07:00", "open")
        utc = DoorEvent.create("lab-door-01", "2026-11-23T03:10:00Z", "open")
        self.assertEqual(local, utc)
        self.assertEqual(DoorEvent.from_json(local.to_json()), local)

    def test_invalid_messages_are_rejected_before_storage(self):
        event = json.loads(next(simulate()).to_json())
        for changes in (
            {"schema_version": True}, {"event_id": "wrong"}, {"state": "ajar"},
            {"observed_at": "2026-11-23T10:10:00"},
            {"observed_at": "2026-11-23T10:10:00+05:70"},
            {"door_id": "Invalid Door"}, {"expected_alert": True},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                store_event(json.dumps(event | changes), self.db)
        self.assertFalse(self.db.exists())

    def test_concurrent_retries_store_one_observation(self):
        payload = next(simulate()).to_json()
        with ThreadPoolExecutor(max_workers=4) as executor:
            outcomes = list(executor.map(lambda _: store_event(payload, self.db)[1], range(12)))
        self.assertEqual(sum(outcomes), 1)
        with closing(sqlite3.connect(self.db)) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM door_state_events").fetchone(), (1,))

    def test_policy_boundaries_use_lab_time(self):
        start = datetime.fromisoformat("2026-11-23T01:00:00+00:00")
        end = datetime.fromisoformat("2026-11-23T11:00:00+00:00")
        self.assertFalse(policy_alert(DoorSession(start, 59)))
        self.assertTrue(policy_alert(DoorSession(start, 60)))
        self.assertTrue(policy_alert(DoorSession(end, 12)))

    def test_evaluation_uses_independent_cases_and_stored_transitions(self):
        training = load_scenarios("training")
        held_out = load_scenarios("evaluation")
        self.assertLess(max(case.opened_at for case in training), min(case.opened_at for case in held_out))
        self.assertTrue(all(not case.expected_alert for case in training))
        events = list(simulate(repeat=True))
        for event in reversed(events):
            store_event(event.to_json(), self.db)
        report = evaluate(self.db)
        self.assertEqual(report["unique_evaluation_events"], 16)
        self.assertEqual(report["rules"]["false_positive_cases"], ["authorized-overnight-maintenance"])
        self.assertEqual(report["rules"]["false_negative_cases"], ["unattended-door-before-rule-threshold"])
        self.assertEqual(report["anomaly"]["false_positive_cases"], ["authorized-daytime-delivery"])
        self.assertEqual(report["anomaly"]["false_negative_cases"], [
            "after-hours-opening", "unauthorized-opening-at-closing",
        ])

    def test_evaluation_rejects_incomplete_telemetry(self):
        store_event(next(simulate()).to_json(), self.db)
        with self.assertRaisesRegex(ValueError, "normal-opening"):
            evaluate(self.db)
