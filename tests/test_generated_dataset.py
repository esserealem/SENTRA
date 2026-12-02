import sys
import io
import sqlite3
import tempfile
import unittest

from pathlib import Path
from contextlib import closing, redirect_stdout

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent / "src")
)

from generate_data import generate_dataset
from pipeline import run_pipeline


class TestGeneratedDataset(unittest.TestCase):

    def setUp(self):
        temp_dir = self.enterContext(
            tempfile.TemporaryDirectory()
        )
        self.root = Path(temp_dir)

    def generate(self, output):
        with redirect_stdout(io.StringIO()):
            generate_dataset(
                events=40,
                employees=3,
                days=1,
                seed=42,
                output=output
            )

    def test_reproducible_generation(self):
        first = self.root / "first"
        second = self.root / "second"

        self.generate(first)
        self.generate(second)

        for filename in [
            "physical_access_logs.csv",
            "digital_auth_logs.csv",
            "identity_registry.csv"
        ]:
            self.assertEqual(
                (first / filename).read_bytes(),
                (second / filename).read_bytes()
            )

    def test_configurable_pipeline_idempotency(self):
        dataset = self.root / "dataset"
        self.generate(dataset)

        def get_counts():
            with closing(
                sqlite3.connect(dataset / "sentra.db")
            ) as connection:
                return tuple(
                    connection.execute(
                        f"SELECT COUNT(*) FROM {table}"
                    ).fetchone()[0]
                    for table in [
                        "security_events",
                        "security_alerts",
                        "digital_accounts",
                        "alert_events"
                    ]
                )

        with redirect_stdout(io.StringIO()):
            run_pipeline(dataset_dir=dataset)

        self.assertEqual(
            get_counts(),
            (40, 6, 3, 55)
        )

        with redirect_stdout(io.StringIO()):
            run_pipeline(dataset_dir=dataset)

        self.assertEqual(
            get_counts(),
            (40, 6, 3, 55)
        )

    def test_existing_output_protection(self):
        dataset = self.root / "dataset"

        self.generate(dataset)

        with self.assertRaises(ValueError):
            self.generate(dataset)


if __name__ == "__main__":
    unittest.main()