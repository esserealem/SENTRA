"""Versioned door state telemetry shared by the simulator and MQTT consumer."""

import json
import re
import sqlite3
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from src.database import DB_PATH


TOPIC = "sentra/lab/v1/door-state"
FIELDS = {"schema_version", "event_id", "door_id", "observed_at", "state"}


@dataclass(frozen=True)
class DoorEvent:
    event_id: str
    door_id: str
    observed_at: str
    state: str

    @classmethod
    def create(cls, door_id, observed_at, state):
        if not isinstance(door_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", door_id):
            raise ValueError("Invalid door_id")
        if state not in ("open", "closed"):
            raise ValueError("Invalid door state")
        if not isinstance(observed_at, str):
            raise ValueError("observed_at must be a timestamp string")
        if not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
            r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
            observed_at,
        ):
            raise ValueError("observed_at must include an explicit UTC offset")
        timestamp = datetime.fromisoformat(observed_at)
        stamp = timestamp.astimezone(timezone.utc).isoformat(timespec="microseconds")
        stamp = stamp.replace("+00:00", "Z")
        event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"sentra:door:v1:{door_id}:{stamp}:{state}"))
        return cls(event_id, door_id, stamp, state)

    def to_json(self):
        return json.dumps({"schema_version": 1, **vars(self)}, separators=(",", ":"))

    @classmethod
    def from_json(cls, payload):
        if len(payload) > 2048:
            raise ValueError("Door payload exceeds 2048 bytes")
        data = json.loads(payload)
        if not isinstance(data, dict) or set(data) != FIELDS:
            raise ValueError("Unexpected door event fields")
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise ValueError("Unsupported door schema version")
        try:
            event = cls.create(data["door_id"], data["observed_at"], data["state"])
        except OverflowError as error:
            raise ValueError("Timestamp outside supported UTC range") from error
        if data["event_id"] != event.event_id:
            raise ValueError("event_id does not match the door observation")
        return event


def store_event(payload, db_path=DB_PATH):
    event = DoorEvent.from_json(payload)
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS door_state_events (
                event_id TEXT PRIMARY KEY NOT NULL,
                door_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('open', 'closed'))
            )
        """)
        result = connection.execute("""
            INSERT INTO door_state_events (event_id, door_id, observed_at, state)
            VALUES (?, ?, ?, ?) ON CONFLICT(event_id) DO NOTHING
        """, (event.event_id, event.door_id, event.observed_at, event.state))
        return event, result.rowcount == 1
