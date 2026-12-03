"""Compare a physical security policy with a fitted normal-behavior model."""

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from statistics import median

from src.door_simulator import load_scenarios


LAB_TIMEZONE = timezone(timedelta(hours=7))
SCORE_THRESHOLD = 3


@dataclass(frozen=True)
class DoorSession:
    opened_at: datetime
    duration_seconds: float

    @property
    def local_hour(self):
        local = self.opened_at.astimezone(LAB_TIMEZONE)
        return local.hour + local.minute / 60 + (local.second + local.microsecond / 1e6) / 3600


def policy_alert(session):
    return not 8 <= session.local_hour < 18 or session.duration_seconds >= 60


def fitted_range(values, scale_floor):
    center = median(values)
    mad = median(abs(value - center) for value in values)
    return center, max(scale_floor, 1.4826 * mad)


@dataclass(frozen=True)
class AnomalyDetector:
    hour_range: tuple[float, float]
    duration_range: tuple[float, float]

    @classmethod
    def fit(cls, sessions):
        return cls(
            fitted_range([session.local_hour for session in sessions], 0.5),
            fitted_range([session.duration_seconds for session in sessions], 2),
        )

    def score(self, session):
        hour_center, hour_scale = self.hour_range
        duration_center, duration_scale = self.duration_range
        hour_distance = abs(session.local_hour - hour_center)
        hour_score = min(hour_distance, 24 - hour_distance) / hour_scale
        duration_score = max(0, session.duration_seconds - duration_center) / duration_scale
        return max(hour_score, duration_score)


def read_sessions(db_path):
    with closing(sqlite3.connect(db_path)) as connection:
        events = connection.execute("""
            SELECT event_id, door_id, observed_at, state FROM door_state_events
            ORDER BY door_id, observed_at, event_id
        """).fetchall()

    pending = {}
    sessions = {}
    for event_id, door_id, observed_at, state in events:
        timestamp = datetime.fromisoformat(observed_at)
        if state == "open":
            pending[door_id] = (event_id, timestamp)
        elif door_id in pending:
            open_id, opened_at = pending.pop(door_id)
            sessions[open_id] = (event_id, DoorSession(opened_at, (timestamp - opened_at).total_seconds()))
    return sessions


def summarize(rows, detector):
    false_positives = [row["scenario"] for row in rows if row[detector] and not row["expected_alert"]]
    false_negatives = [row["scenario"] for row in rows if not row[detector] and row["expected_alert"]]
    return {
        "true_positives": sum(row[detector] and row["expected_alert"] for row in rows),
        "true_negatives": sum(not row[detector] and not row["expected_alert"] for row in rows),
        "false_positives": len(false_positives),
        "false_negatives": len(false_negatives),
        "false_positive_cases": false_positives,
        "false_negative_cases": false_negatives,
    }


def evaluate(db_path):
    training = load_scenarios("training")
    model = AnomalyDetector.fit([
        DoorSession(case.opened_at, case.duration_seconds) for case in training
    ])
    sessions = read_sessions(db_path)
    rows = []
    for case in load_scenarios("evaluation"):
        opened, closed = case.events
        matched = sessions.get(opened.event_id)
        if matched is None or matched[0] != closed.event_id:
            raise ValueError(f"Missing or mismatched door transitions for {case.name}")
        _, session = matched
        score = model.score(session)
        rows.append({
            "scenario": case.name,
            "expected_alert": case.expected_alert,
            "rules": policy_alert(session),
            "anomaly": score >= SCORE_THRESHOLD,
            "anomaly_score": round(score, 3),
        })
    return {
        "training_sessions": len(training),
        "evaluation_sessions": len(rows),
        "unique_evaluation_events": len(rows) * 2,
        "anomaly_threshold": SCORE_THRESHOLD,
        "rules": summarize(rows, "rules"),
        "anomaly": summarize(rows, "anomaly"),
        "scenarios": rows,
    }
