import copy
import csv
import json
import sqlite3
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch, mock_open

sys.path.insert(
    0, str(Path(__file__).resolve().parent.parent / "src")
)

from osint import (
    fetch_catalog,
    normalize_catalog,
    store_catalog,
    export_catalog
)


class TestOSINT(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.db"

        self.db_path.touch()

        self.catalog = {
            "catalogVersion": "2026.12.01",
            "dateReleased": "2026-12-01T10:00:00Z",
            "count": 1,
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-12345",
                    "vendorProject": "Test Vendor",
                    "product": "Test Product",
                    "vulnerabilityName": "Test Vulnerability",
                    "dateAdded": "2026-12-01",
                    "dueDate": "2026-12-15",
                    "shortDescription": "Synthetic test record",
                    "requiredAction": "Apply vendor updates",
                    "knownRansomwareCampaignUse": "Unknown",
                    "forensicTriage": "No",
                    "cwes": ["CWE-79"],
                    "notes": ""
                }
            ]
        }

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_catalog_retrieval(self):
        response = mock_open(
            read_data=json.dumps(self.catalog)
        )

        with patch("osint.urlopen", response):
            result = fetch_catalog()

        self.assertEqual(result, self.catalog)

    def test_valid_catalog(self):
        records = normalize_catalog(self.catalog)

        self.assertEqual(len(records), 1)
        self.assertEqual(
            records[0]["cve_id"], "CVE-2026-12345"
        )
        self.assertEqual(records[0]["vendor"], "Test Vendor")
        self.assertEqual(records[0]["cwes"], "CWE-79")

    def test_invalid_cve(self):
        self.catalog["vulnerabilities"][0]["cveID"] = "INVALID"

        with self.assertRaises(ValueError):
            normalize_catalog(self.catalog)

    def test_missing_required_field(self):
        del self.catalog["vulnerabilities"][0]["vendorProject"]

        with self.assertRaises(ValueError):
            normalize_catalog(self.catalog)

    def test_invalid_date(self):
        self.catalog["vulnerabilities"][0]["dateAdded"] = "invalid"

        with self.assertRaises(ValueError):
            normalize_catalog(self.catalog)

    def test_duplicate_cve(self):
        duplicate = copy.deepcopy(
            self.catalog["vulnerabilities"][0]
        )

        self.catalog["vulnerabilities"].append(duplicate)
        self.catalog["count"] = 2

        with self.assertRaises(ValueError):
            normalize_catalog(self.catalog)

    def test_catalog_count_mismatch(self):
        self.catalog["count"] = 10

        with self.assertRaises(ValueError):
            normalize_catalog(self.catalog)

    def test_snapshot_replacement(self):
        records = normalize_catalog(self.catalog)

        first = store_catalog(records, self.db_path)
        second = store_catalog(records, self.db_path)

        self.assertEqual(first, (0, 1))
        self.assertEqual(second, (1, 1))

        records[0]["required_action"] = "Updated remediation"

        store_catalog(records, self.db_path)

        with sqlite3.connect(self.db_path) as connection:
            action = connection.execute(
                "SELECT required_action FROM threat_intelligence"
            ).fetchone()[0]

        connection.close()

        self.assertEqual(action, "Updated remediation")

    def test_transaction_rollback(self):
        records = normalize_catalog(self.catalog)

        store_catalog(records, self.db_path)

        # Force a duplicate primary-key insertion.
        invalid_records = records + records

        with self.assertRaises(sqlite3.IntegrityError):
            store_catalog(invalid_records, self.db_path)

        with sqlite3.connect(self.db_path) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM threat_intelligence"
            ).fetchone()[0]

        connection.close()

        self.assertEqual(count, 1)

    def test_csv_export(self):
        records = normalize_catalog(self.catalog)

        store_catalog(records, self.db_path)

        output_path = export_catalog(self.db_path)

        self.assertTrue(output_path.is_file())

        with output_path.open(
            encoding="utf-8-sig", newline=""
        ) as file:
            rows = list(csv.DictReader(file))

        self.assertEqual(len(rows), 1)
        self.assertEqual(
            rows[0]["cve_id"], "CVE-2026-12345"
        )


if __name__ == "__main__":
    unittest.main()