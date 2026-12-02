import sys
import unittest
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent / "src")
)

from validation import validate_event


class TestValidation(unittest.TestCase):

    def setUp(self):
        self.event = {
            "event_id": "TEST-001",
            "timestamp": "2026-11-27 08:00:00",
            "employee_id": "EMP-001",
            "facility_id": "FAC-001",
            "access_point": "Main Entrance",
            "event_type": "CARD_SCAN",
            "result": "GRANTED",
            "restricted_area": "False",
        }

    def test_valid_event(self):
        normalized, error = validate_event(self.event)

        self.assertIsNone(error)
        self.assertIsNotNone(normalized)

    def test_missing_employee_id(self):
        self.event["employee_id"] = ""

        normalized, error = validate_event(self.event)

        self.assertIsNone(normalized)
        self.assertIsNotNone(error)

    def test_invalid_timestamp(self):
        self.event["timestamp"] = "INVALID_DATE"

        normalized, error = validate_event(self.event)

        self.assertIsNone(normalized)
        self.assertEqual(error, "Invalid timestamp")

    def test_invalid_access_result(self):
        self.event["result"] = "UNKNOWN"

        normalized, error = validate_event(self.event)

        self.assertIsNone(normalized)
        self.assertEqual(error, "Invalid access result")

    def test_result_normalization(self):
        self.event["result"] = " granted "

        normalized, error = validate_event(self.event)

        self.assertIsNone(error)
        self.assertEqual(normalized["result"], "GRANTED")

    def test_boolean_conversion(self):
        self.event["restricted_area"] = "True"

        normalized, error = validate_event(self.event)

        self.assertIsNone(error)
        self.assertEqual(normalized["restricted_area"], 1)

    def test_digital_event(self):
        self.event["event_type"] = "LOGIN"
        self.event["account_id"] = "acct-001"

        normalized, error = validate_event(self.event)

        self.assertIsNone(error)
        self.assertEqual(normalized["event_type"], "LOGIN")
        self.assertEqual(normalized["account_id"], "acct-001")

    def test_unsupported_event_type(self):
        self.event["event_type"] = "UNKNOWN"

        normalized, error = validate_event(self.event)

        self.assertIsNone(normalized)
        self.assertEqual(error, "Unsupported event type")

    def test_missing_digital_account(self):
        self.event["event_type"] = "LOGIN"

        normalized, error = validate_event(self.event)

        self.assertIsNone(normalized)
        self.assertEqual(error, "Missing digital account ID")

    def test_unresolved_identity(self):
        self.event["event_type"] = "LOGIN"
        self.event["account_id"] = "acct-999"
        self.event["employee_id"] = "UNRESOLVED:acct-999"

        normalized, error = validate_event(self.event)

        self.assertIsNone(error)
        self.assertEqual(
            normalized["employee_id"],
            "UNRESOLVED:acct-999"
        )


if __name__ == "__main__":
    unittest.main()