import sqlite3
import hashlib
from collections import defaultdict, deque
from contextlib import closing
from datetime import datetime, timedelta

from database import DB_PATH, initialize_database


RULE_ID = "PHY-001"
THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=10)


def detect_repeated_access_denial():
    alerts_created = 0
    event_windows = defaultdict(deque)

    with closing(sqlite3.connect(DB_PATH)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")

        events = connection.execute("""
            SELECT *
            FROM security_events
            WHERE result = 'DENIED'
              AND event_type = 'CARD_SCAN'
            ORDER BY timestamp, event_id
        """).fetchall()

        with connection:
            for event in events:
                key = (
                    event["employee_id"],
                    event["facility_id"],
                    event["access_point"],
                )

                event_time = datetime.fromisoformat(
                    event["timestamp"]
                )

                window = event_windows[key]

                while window and (
                    event_time - window[0][0] > TIME_WINDOW
                ):
                    window.popleft()

                window.append((event_time, event))

                if len(window) >= THRESHOLD:
                    evidence = [item[1] for item in window]

                    alert_id = create_alert_id(evidence)

                    description = (
                        f"{len(evidence)} denied access attempts "
                        f"by {event['employee_id']} at "
                        f"{event['access_point']} within 10 minutes."
                    )

                    cursor = connection.execute("""
                        INSERT INTO security_alerts (
                            alert_id,
                            rule_id,
                            employee_id,
                            facility_id,
                            access_point,
                            severity,
                            description,
                            first_event_at,
                            last_event_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(alert_id) DO NOTHING
                    """, (
                        alert_id,
                        RULE_ID,
                        event["employee_id"],
                        event["facility_id"],
                        event["access_point"],
                        "HIGH",
                        description,
                        evidence[0]["timestamp"],
                        evidence[-1]["timestamp"],
                    ))

                    alerts_created += cursor.rowcount

                    connection.executemany("""
                        INSERT INTO alert_events (
                            alert_id, event_id
                        )
                        VALUES (?, ?)
                        ON CONFLICT(alert_id, event_id) DO NOTHING
                    """, [
                        (alert_id, item["event_id"])
                        for item in evidence
                    ])

                    window.clear()

    return alerts_created


def create_alert_id(evidence):
    event_ids = "|".join(
        event["event_id"] for event in evidence
    )

    fingerprint = f"{RULE_ID}|{event_ids}"

    return "ALT-" + hashlib.sha256(
        fingerprint.encode("utf-8")
    ).hexdigest()


if __name__ == "__main__":
    initialize_database()

    created = detect_repeated_access_denial()

    print(f"[DETECTION] New alerts generated: {created}")