import subprocess
import sys
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent

DATASET_DIR = (
    BASE_DIR / "data" / "processed" /
    "generated" / "demo"
)

DB_PATH = DATASET_DIR / "sentra.db"
REPORTING_DIR = DATASET_DIR / "reporting"

REQUIRED_FILES = [
    "physical_access_logs.csv",
    "digital_auth_logs.csv",
    "identity_registry.csv"
]


def run_step(title, arguments):
    print("\n" + "=" * 60, flush=True)
    print(title, flush=True)
    print("=" * 60, flush=True)

    subprocess.run(
        [sys.executable, *arguments],
        cwd=BASE_DIR,
        check=True
    )


def prepare_dataset():
    existing_files = [
        name for name in REQUIRED_FILES
        if (DATASET_DIR / name).is_file()
    ]

    if len(existing_files) == len(REQUIRED_FILES):
        print("[DATASET] Existing dataset found.")
        print("[DATASET] Preserving existing security records.")
        return

    if DATASET_DIR.exists():
        raise RuntimeError(
            "Dataset directory already exists but is incomplete. "
            "Inspect it before generating new data."
        )

    run_step(
        "STEP 1 - Synthetic Dataset Generation",
        [
            "src/generate_data.py",
            "--events", "10000",
            "--employees", "200",
            "--days", "30",
            "--seed", "42"
        ]
    )

    if not all(
        (DATASET_DIR / name).is_file()
        for name in REQUIRED_FILES
    ):
        raise RuntimeError(
            "Dataset generation did not produce all required files."
        )


def main():
    print("=" * 60)
    print("SENTRA - Automated Security Analytics Workflow")
    print("=" * 60)

    prepare_dataset()

    run_step(
        "STEP 2 - Security Analytics Pipeline",
        [
            "src/pipeline.py",
            "--dataset-dir",
            str(DATASET_DIR)
        ]
    )

    run_step(
        "STEP 3 - SQL Analytics and Reporting",
        [
            "src/reporting.py",
            "--db",
            str(DB_PATH)
        ]
    )

    run_step(
        "STEP 4 - External Threat Intelligence",
        [
            "src/osint.py",
            "--db",
            str(DB_PATH)
        ]
    )

    print("\n" + "=" * 60)
    print("SENTRA workflow completed successfully.")
    print("=" * 60)

    print(f"[DATABASE] {DB_PATH}")
    print(f"[REPORTING] {REPORTING_DIR}")
    print("[POWER BI] Open SENTRA and click Refresh.")


if __name__ == "__main__":
    try:
        main()

    except (
        subprocess.CalledProcessError,
        RuntimeError,
        OSError
    ) as error:
        print(f"\n[ERROR] {error}", file=sys.stderr)
        sys.exit(1)