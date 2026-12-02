import csv
from pathlib import Path

from database import (
    initialize_database,
    sync_identity_registry,
)


BASE_DIR = Path(__file__).resolve().parent.parent

RAW_DATA_PATH = (
    BASE_DIR / "data" / "raw" / "physical_access_logs.csv"
)

DIGITAL_DATA_PATH = (
    BASE_DIR / "data" / "raw" / "digital_auth_logs.csv"
)


def load_security_events(file_path):
    with open(
        file_path, "r", encoding="utf-8-sig", newline=""
    ) as file:
        return list(csv.DictReader(file))


def load_digital_events(file_path, account_mapping):
    raw_events = load_security_events(file_path)
    normalized_events = []

    outcome_mapping = {
        "SUCCESS": "GRANTED",
        "FAILURE": "DENIED",
    }

    for event in raw_events:
        account = (event.get("account_id") or "").strip()
        outcome = (event.get("outcome") or "").strip().upper()

        employee = account_mapping.get(account)

        if not employee and account:
            employee = f"UNRESOLVED:{account}"

        normalized = {
            "event_id": event.get("event_id"),
            "timestamp": event.get("timestamp"),
            "employee_id": employee or "",
            "account_id": account,
            "facility_id": event.get("facility_id"),
            "access_point": event.get("system"),
            "event_type": "LOGIN",
            "result": outcome_mapping.get(outcome, ""),
            "restricted_area": "False",
        }

        if None in event:
            normalized[None] = event[None]

        normalized_events.append(normalized)

    return normalized_events


if __name__ == "__main__":
    initialize_database()

    mapping = sync_identity_registry()

    physical = load_security_events(RAW_DATA_PATH)

    digital = load_digital_events(
        DIGITAL_DATA_PATH, mapping
    )

    print(f"Registered accounts: {len(mapping)}")
    print(f"Physical events: {len(physical)}")
    print(f"Digital events: {len(digital)}")