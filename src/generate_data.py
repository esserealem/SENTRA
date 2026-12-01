import argparse
import csv
import random

from datetime import datetime, timedelta
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

DEFAULT_OUTPUT = (
    BASE_DIR / "data" / "processed" / "generated" / "demo"
)

START_DATE = datetime(2026, 11, 1)

FACILITIES = [
    "FAC-001",
    "FAC-002",
    "FAC-003",
    "FAC-004",
    "FAC-005",
]

ACCESS_POINTS = [
    "Main Entrance",
    "Server Room",
    "Warehouse Entrance",
    "Control Room",
    "Parking Entrance",
]

SYSTEMS = [
    "Internal Portal",
    "Inventory System",
    "Operations Portal",
    "Administration Portal",
]

RESTRICTED_AREAS = {
    "Server Room",
    "Control Room",
}


def write_csv(path, headers, records):
    with open(
        path, "w", encoding="utf-8", newline=""
    ) as file:
        writer = csv.writer(file)
        writer.writerow(headers)
        writer.writerows(records)


def generate_dataset(
    events,
    employees,
    days,
    seed,
    output
):
    if events < 40:
        raise ValueError("At least 40 events are required")

    if employees < 3:
        raise ValueError("At least 3 employees are required")

    if days < 1:
        raise ValueError("At least 1 day is required")

    if output.exists():
        raise ValueError(
            f"Output directory already exists: {output}"
        )

    rng = random.Random(seed)

    identities = [
        (f"acct-{i:04d}", f"EMP-{i:04d}")
        for i in range(1, employees + 1)
    ]

    physical = []
    digital = []

    def add_physical(
        timestamp,
        employee,
        facility,
        access_point,
        result
    ):
        physical.append([
            f"GEN-P-{len(physical) + 1:07d}",
            timestamp.isoformat(sep=" "),
            employee,
            facility,
            access_point,
            "CARD_SCAN",
            result,
            str(access_point in RESTRICTED_AREAS),
        ])

    def add_digital(
        timestamp,
        account,
        facility,
        system,
        outcome
    ):
        digital.append([
            f"GEN-D-{len(digital) + 1:07d}",
            timestamp.isoformat(sep=" "),
            account,
            facility,
            system,
            outcome,
        ])

    scenario_days = min(
        days,
        max(1, events // 100)
    )

    selected_days = rng.sample(
        range(days), scenario_days
    )

    # Inject controlled suspicious activity.

    for day in selected_days:
        date = START_DATE + timedelta(days=day)

        hybrid, physical_only, digital_only = (
            rng.sample(identities, 3)
        )

        facility = rng.choice(FACILITIES)

        # HYB-001: Related physical and digital events.

        for i in range(5):
            add_physical(
                date + timedelta(hours=8, minutes=i),
                hybrid[1],
                facility,
                "Server Room",
                "DENIED",
            )

        for i in range(10):
            add_digital(
                date + timedelta(
                    hours=8,
                    minutes=10,
                    seconds=i * 30
                ),
                hybrid[0],
                facility,
                "Internal Portal",
                "FAILURE",
            )

        # PHY-001: Standalone physical access denial.

        for i in range(5):
            add_physical(
                date + timedelta(hours=10, minutes=i),
                physical_only[1],
                facility,
                "Control Room",
                "DENIED",
            )

        # DIG-001: Standalone digital login failure.

        for i in range(10):
            add_digital(
                date + timedelta(
                    hours=13,
                    seconds=i * 30
                ),
                digital_only[0],
                facility,
                "Operations Portal",
                "FAILURE",
            )

        # Unknown digital identity.

        for i in range(10):
            add_digital(
                date + timedelta(
                    hours=15,
                    seconds=i * 30
                ),
                f"unknown-{day + 1:04d}",
                facility,
                "Administration Portal",
                "FAILURE",
            )

    injected_events = len(physical) + len(digital)

    # Fill the remaining dataset with background activity.

    remaining = events - injected_events

    for _ in range(remaining):
        account, employee = rng.choice(identities)

        timestamp = START_DATE + timedelta(
            seconds=rng.randrange(days * 86400)
        )

        facility = rng.choice(FACILITIES)

        if rng.random() < 0.5:
            result = (
                "DENIED"
                if rng.random() < 0.03
                else "GRANTED"
            )

            add_physical(
                timestamp,
                employee,
                facility,
                rng.choice(ACCESS_POINTS),
                result,
            )

        else:
            outcome = (
                "FAILURE"
                if rng.random() < 0.05
                else "SUCCESS"
            )

            add_digital(
                timestamp,
                account,
                facility,
                rng.choice(SYSTEMS),
                outcome,
            )

    physical.sort(key=lambda row: (row[1], row[0]))
    digital.sort(key=lambda row: (row[1], row[0]))

    output.mkdir(parents=True, exist_ok=False)

    write_csv(
        output / "physical_access_logs.csv",
        [
            "event_id",
            "timestamp",
            "employee_id",
            "facility_id",
            "access_point",
            "event_type",
            "result",
            "restricted_area",
        ],
        physical,
    )

    write_csv(
        output / "digital_auth_logs.csv",
        [
            "event_id",
            "timestamp",
            "account_id",
            "facility_id",
            "system",
            "outcome",
        ],
        digital,
    )

    write_csv(
        output / "identity_registry.csv",
        ["account_id", "employee_id"],
        identities,
    )

    print("=" * 50)
    print("SENTRA - Synthetic Dataset Generator")
    print("=" * 50)

    print(f"[CONFIG] Random seed: {seed}")
    print(f"[CONFIG] Monitoring days: {days}")
    print(f"[IDENTITY] Registered accounts: {employees}")
    print(f"[DATA] Physical events: {len(physical)}")
    print(f"[DATA] Digital events: {len(digital)}")
    print(f"[DATA] Total events: {len(physical) + len(digital)}")
    print(f"[DATA] Background events: {remaining}")
    print(f"[SCENARIO] Scenario days: {scenario_days}")
    print(f"[SCENARIO] Injected events: {injected_events}")
    print(f"[OUTPUT] {output}")

    print("=" * 50)
    print("Dataset generated successfully.")
    print("=" * 50)


def main():
    parser = argparse.ArgumentParser(
        description="Generate synthetic SENTRA security logs."
    )

    parser.add_argument(
        "--events", type=int, default=10000
    )

    parser.add_argument(
        "--employees", type=int, default=200
    )

    parser.add_argument(
        "--days", type=int, default=30
    )

    parser.add_argument(
        "--seed", type=int, default=42
    )

    parser.add_argument(
        "--output", type=Path, default=DEFAULT_OUTPUT
    )

    args = parser.parse_args()

    try:
        generate_dataset(
            events=args.events,
            employees=args.employees,
            days=args.days,
            seed=args.seed,
            output=args.output,
        )

    except (ValueError, OSError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()