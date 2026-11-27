import sqlite3
from pathlib import Path
from contextlib import closing


BASE_DIR = Path(__file__).resolve().parent.parent

DB_PATH = BASE_DIR / "data" / "processed" / "sentra.db"
SCHEMA_PATH = BASE_DIR / "sql" / "schema.sql"


def initialize_database():
    with closing(sqlite3.connect(DB_PATH)) as connection:
        with connection:
            schema = SCHEMA_PATH.read_text(encoding="utf-8")
            connection.executescript(schema)


def insert_events(events):
    query = """
        INSERT INTO security_events (
            event_id,
            timestamp,
            employee_id,
            facility_id,
            access_point,
            event_type,
            result,
            restricted_area
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(event_id) DO NOTHING
    """

    with closing(sqlite3.connect(DB_PATH)) as connection:
        with connection:
            before = connection.total_changes

            connection.executemany(
                query,
                [
                    (
                        event["event_id"],
                        event["timestamp"],
                        event["employee_id"],
                        event["facility_id"],
                        event["access_point"],
                        event["event_type"],
                        event["result"],
                        event["restricted_area"],
                    )
                    for event in events
                ]
            )

            inserted = connection.total_changes - before

    return inserted


def count_events():
    with closing(sqlite3.connect(DB_PATH)) as connection:
        result = connection.execute(
            "SELECT COUNT(*) FROM security_events"
        ).fetchone()

        return result[0]