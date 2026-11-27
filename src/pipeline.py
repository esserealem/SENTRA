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
)

from detection import (
    detect_repeated_access_denial,
    detect_brute_force,
    detect_hybrid_correlation,
)


def run_pipeline():
    print("=" * 45)
    print("SENTRA - Security Analytics Pipeline")
    print("=" * 45)

    initialize_database()

    account_mapping = sync_identity_registry()

    print(f"[IDENTITY] Registered accounts: {len(account_mapping)}")

    physical_events = load_security_events(
        RAW_DATA_PATH
    )

    digital_events = load_digital_events(
        DIGITAL_DATA_PATH,
        account_mapping
    )

    raw_events = physical_events + digital_events

    print(f"[EXTRACT] Physical events: {len(physical_events)}")
    print(f"[EXTRACT] Digital events: {len(digital_events)}")
    print(f"[EXTRACT] Total events: {len(raw_events)}")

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

    physical_alerts = detect_repeated_access_denial()
    digital_alerts = detect_brute_force()
    hybrid_alerts = detect_hybrid_correlation()

    print(f"[PHY-001] New physical alerts: {physical_alerts}")
    print(f"[DIG-001] New digital alerts: {digital_alerts}")
    print(f"[HYB-001] New hybrid alerts: {hybrid_alerts}")

    total_alerts = (
        physical_alerts + digital_alerts + hybrid_alerts
    )

    print(f"[DETECTION] Total new alerts: {total_alerts}")

    print("=" * 45)
    print("Pipeline completed successfully.")
    print("=" * 45)


if __name__ == "__main__":
    run_pipeline()