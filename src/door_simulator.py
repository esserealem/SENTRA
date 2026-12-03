"""Generate simulated door transitions and keep evaluation labels out of telemetry."""

import csv
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from src.door_events import DoorEvent


FIXTURES = Path(__file__).resolve().parent.parent / "data" / "door_lab"


@dataclass(frozen=True)
class Scenario:
    name: str
    opened_at: datetime
    duration_seconds: int
    expected_alert: bool

    @property
    def events(self):
        closed_at = self.opened_at + timedelta(seconds=self.duration_seconds)
        return (
            DoorEvent.create("lab-door-01", self.opened_at.isoformat(), "open"),
            DoorEvent.create("lab-door-01", closed_at.isoformat(), "closed"),
        )


def load_scenarios(split):
    with (FIXTURES / f"{split}.csv").open(encoding="utf-8", newline="") as file:
        return [
            Scenario(
                row["scenario"],
                datetime.fromisoformat(row["opened_at"]),
                int(row["duration_seconds"]),
                row["expected_alert"] == "1",
            )
            for row in csv.DictReader(file)
        ]


def simulate(repeat=False):
    for scenario in load_scenarios("evaluation"):
        for event in scenario.events:
            yield event
            if repeat:
                yield event
