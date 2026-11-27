from ingestion import load_security_events, RAW_DATA_PATH
from validation import validate_events
from database import (
    initialize_database,
    insert_events,
    count_events,
)
from detection import detect_repeated_access_denial


def run_pipeline():
    print("=" * 45)
    print("SENTRA - Security Analytics Pipeline")
    print("=" * 45)

    raw_events = load_security_events(RAW_DATA_PATH)

    print(f"[EXTRACT] Records loaded: {len(raw_events)}")

    valid_events, rejected_events = validate_events(
        raw_events
    )

    print(f"[TRANSFORM] Valid records: {len(valid_events)}")
    print(f"[TRANSFORM] Rejected records: {len(rejected_events)}")

    for rejected in rejected_events:
        print(f"[ERROR] {rejected['error']}")

    initialize_database()

    inserted = insert_events(valid_events)

    print(f"[LOAD] New records inserted: {inserted}")
    print(f"[LOAD] Existing event IDs skipped: "
          f"{len(valid_events) - inserted}")

    print(f"[DATABASE] Total stored events: {count_events()}")

    alerts_created = detect_repeated_access_denial()

    print(f"[DETECTION] New alerts generated: {alerts_created}")

    print("=" * 45)
    print("Pipeline completed successfully.")
    print("=" * 45)


if __name__ == "__main__":
    run_pipeline()