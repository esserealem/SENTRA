import argparse

from pathlib import Path
from time import perf_counter

from ingestion import (
    load_security_events,
    load_digital_events,
    RAW_DATA_PATH,
    DIGITAL_DATA_PATH,
)

from validation import validate_events

from database import (
    initialize_database,
    sync_identity_registry,
    insert_events,
    count_events,
    REGISTRY_PATH,
    DB_PATH,
)

from detection import (
    detect_repeated_access_denial,
    detect_brute_force,
    detect_hybrid_correlation,
)


def run_pipeline(dataset_dir=None):

    started = perf_counter()

    if dataset_dir is None:
        physical_path = RAW_DATA_PATH
        digital_path = DIGITAL_DATA_PATH
        registry_path = REGISTRY_PATH
        db_path = None

    else:
        dataset_dir = Path(dataset_dir).resolve()

        physical_path = (
            dataset_dir / "physical_access_logs.csv"
        )

        digital_path = (
            dataset_dir / "digital_auth_logs.csv"
        )

        registry_path = (
            dataset_dir / "identity_registry.csv"
        )

        db_path = dataset_dir / "sentra.db"

    required_files = [
        physical_path,
        digital_path,
        registry_path,
    ]

    for path in required_files:
        if not path.is_file():
            raise FileNotFoundError(
                f"Required dataset file missing: {path}"
            )

    print("=" * 50)
    print("SENTRA - Security Analytics Pipeline")
    print("=" * 50)

    print(
        f"[DATABASE] Destination: "
        f"{db_path if db_path is not None else DB_PATH}"
    )

    initialize_database(db_path=db_path)

    account_mapping = sync_identity_registry(
        registry_path,
        db_path=db_path
    )

    print(
        f"[IDENTITY] Registered accounts: "
        f"{len(account_mapping)}"
    )

    extract_started = perf_counter()

    physical_events = load_security_events(
        physical_path
    )

    digital_events = load_digital_events(
        digital_path,
        account_mapping
    )

    raw_events = physical_events + digital_events

    extract_elapsed = perf_counter() - extract_started

    print(
        f"[EXTRACT] Physical events: "
        f"{len(physical_events)}"
    )

    print(
        f"[EXTRACT] Digital events: "
        f"{len(digital_events)}"
    )

    print(f"[EXTRACT] Total events: {len(raw_events)}")

    transform_started = perf_counter()

    valid_events, rejected_events = validate_events(
        raw_events
    )

    transform_elapsed = (
        perf_counter() - transform_started
    )

    print(
        f"[TRANSFORM] Valid records: "
        f"{len(valid_events)}"
    )

    print(
        f"[TRANSFORM] Rejected records: "
        f"{len(rejected_events)}"
    )

    for rejected in rejected_events:
        print(f"[ERROR] {rejected['error']}")

    load_started = perf_counter()

    inserted = insert_events(
        valid_events,
        db_path=db_path
    )

    load_elapsed = perf_counter() - load_started

    print(f"[LOAD] New records inserted: {inserted}")

    print(
        f"[LOAD] Existing event IDs skipped: "
        f"{len(valid_events) - inserted}"
    )

    print(
        f"[DATABASE] Total stored events: "
        f"{count_events(db_path=db_path)}"
    )

    detection_started = perf_counter()

    physical_alerts = detect_repeated_access_denial(
        db_path=db_path
    )

    digital_alerts = detect_brute_force(
        db_path=db_path
    )

    hybrid_alerts = detect_hybrid_correlation(
        db_path=db_path
    )

    detection_elapsed = (
        perf_counter() - detection_started
    )

    print(
        f"[PHY-001] New physical alerts: "
        f"{physical_alerts}"
    )

    print(
        f"[DIG-001] New digital alerts: "
        f"{digital_alerts}"
    )

    print(
        f"[HYB-001] New hybrid alerts: "
        f"{hybrid_alerts}"
    )

    total_alerts = (
        physical_alerts
        + digital_alerts
        + hybrid_alerts
    )

    print(f"[DETECTION] Total new alerts: {total_alerts}")

    elapsed = perf_counter() - started

    throughput = (
        len(raw_events) / elapsed
        if elapsed > 0
        else 0
    )

    print("-" * 50)

    print("[PERFORMANCE] Execution summary")

    print(f"Extraction:     {extract_elapsed:.4f} seconds")
    print(f"Transformation: {transform_elapsed:.4f} seconds")
    print(f"Database load:  {load_elapsed:.4f} seconds")
    print(f"Detection:      {detection_elapsed:.4f} seconds")
    print(f"Total runtime:  {elapsed:.4f} seconds")
    print(f"Throughput:     {throughput:,.2f} events/second")

    print("=" * 50)
    print("Pipeline completed successfully.")
    print("=" * 50)


def main():
    parser = argparse.ArgumentParser(
        description="Execute the SENTRA security pipeline."
    )

    parser.add_argument(
        "--dataset-dir",
        type=Path,
        default=None,
        help=(
            "Directory containing physical logs, digital "
            "logs and the identity registry. A separate "
            "database will be created in this directory."
        )
    )

    args = parser.parse_args()

    run_pipeline(dataset_dir=args.dataset_dir)


if __name__ == "__main__":
    main()