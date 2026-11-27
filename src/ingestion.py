import csv
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

RAW_DATA_PATH = (
    BASE_DIR / "data" / "raw" / "physical_access_logs.csv"
)


def load_security_events(file_path):
    with open(file_path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        return list(reader)


if __name__ == "__main__":
    events = load_security_events(RAW_DATA_PATH)

    print(f"Total events loaded: {len(events)}")

    for event in events[:3]:
        print(event)