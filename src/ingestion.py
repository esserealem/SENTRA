import csv
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

RAW_DATA_PATH = (
    BASE_DIR / "data" / "raw" / "physical_access_logs.csv"
)

DIGITAL_DATA_PATH = (
    BASE_DIR / "data" / "raw" / "digital_auth_logs.csv"
)


ACCOUNT_MAPPING = {
    "acct-001": "EMP-001",
    "acct-003": "EMP-003",
    "acct-004": "EMP-004",
    "acct-007": "EMP-007",
}


def load_security_events(file_path):
    with open(file_path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        return list(reader)


def load_digital_events(file_path):
    raw_events = load_security_events(file_path)
    normalized_events = []

    outcome_mapping = {
        "SUCCESS": "GRANTED",
        "FAILURE": "DENIED",
    }

    for event in raw_events:
        account = (event.get("account_id") or "").strip()
        outcome = (event.get("outcome") or "").strip().upper()

        normalized = {
            "event_id": event.get("event_id"),
            "timestamp": event.get("timestamp"),
            "employee_id": ACCOUNT_MAPPING.get(account, ""),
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
    physical = load_security_events(RAW_DATA_PATH)
    digital = load_digital_events(DIGITAL_DATA_PATH)

    print(f"Physical events: {len(physical)}")
    print(f"Digital events: {len(digital)}")