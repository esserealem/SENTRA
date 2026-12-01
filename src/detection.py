import sqlite3
import hashlib
from collections import defaultdict, deque
from contextlib import closing
from datetime import datetime, timedelta

from database import DB_PATH, initialize_database


def create_alert_id(rule_id, evidence):
    event_ids = "|".join(
        event["event_id"] for event in evidence
    )

    fingerprint = f"{rule_id}|{event_ids}"

    return "ALT-" + hashlib.sha256(
        fingerprint.encode("utf-8")
    ).hexdigest()


def save_alert(
    connection,
    rule_id,
    evidence,
    severity,
    description,
    resource
):
    evidence = sorted(
        evidence,
        key=lambda event: (
            event["timestamp"],
            event["event_id"]
        )
    )

    alert_id = create_alert_id(rule_id, evidence)
    subject = evidence[-1]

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
        rule_id,
        subject["employee_id"],
        subject["facility_id"],
        resource,
        severity,
        description,
        evidence[0]["timestamp"],
        evidence[-1]["timestamp"],
    ))

    created = cursor.rowcount

    connection.executemany("""
        INSERT INTO alert_events (
            alert_id, event_id
        )
        VALUES (?, ?)
        ON CONFLICT(alert_id, event_id) DO NOTHING
    """, [
        (alert_id, event["event_id"])
        for event in evidence
    ])

    return created


def detect_event_burst(
    rule_id,
    event_type,
    threshold,
    minutes,
    activity,
    db_path=None
):
    alerts_created = 0
    event_windows = defaultdict(deque)
    time_window = timedelta(minutes=minutes)

    with closing(sqlite3.connect(db_path if db_path is not None else DB_PATH)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")

        events = connection.execute("""
            SELECT *
            FROM security_events
            WHERE result = 'DENIED'
              AND event_type = ?
            ORDER BY timestamp, event_id
        """, (event_type,)).fetchall()

        with connection:
            for event in events:
                key = (
                    event["employee_id"],
                    event["facility_id"],
                    event["access_point"],
                    event["account_id"]
                    if event_type == "LOGIN"
                    else None,
                )

                event_time = datetime.fromisoformat(
                    event["timestamp"]
                )

                window = event_windows[key]

                while window and (
                    event_time - window[0][0] > time_window
                ):
                    window.popleft()

                window.append((event_time, event))

                if len(window) >= threshold:
                    evidence = [
                        item[1] for item in window
                    ]

                    description = (
                        f"{len(evidence)} {activity} "
                        f"by {event['employee_id']} at "
                        f"{event['access_point']} "
                        f"within {minutes} minutes."
                    )

                    alerts_created += save_alert(
                        connection,
                        rule_id,
                        evidence,
                        "HIGH",
                        description,
                        event["access_point"]
                    )

                    window.clear()

    return alerts_created


def detect_repeated_access_denial(db_path=None):
    return detect_event_burst(
        rule_id="PHY-001",
        event_type="CARD_SCAN",
        threshold=5,
        minutes=10,
        activity="denied access attempts",
        db_path=db_path
    )


def detect_brute_force(db_path=None):
    return detect_event_burst(
        rule_id="DIG-001",
        event_type="LOGIN",
        threshold=10,
        minutes=5,
        activity="failed login attempts",
        db_path=db_path
    )


def detect_hybrid_correlation(db_path=None):
    alerts_created = 0

    with closing(sqlite3.connect(db_path if db_path is not None else DB_PATH)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")

        candidates = connection.execute("""
            SELECT
                p.alert_id AS physical_alert_id,
                d.alert_id AS digital_alert_id,
                p.employee_id,
                p.facility_id,
                p.access_point AS physical_resource,
                d.access_point AS digital_resource,
                p.last_event_at AS physical_time,
                d.last_event_at AS digital_time
            FROM security_alerts p
            JOIN security_alerts d
                ON p.employee_id = d.employee_id
                AND p.facility_id = d.facility_id
            WHERE p.rule_id = 'PHY-001'
              AND d.rule_id = 'DIG-001'
              AND p.employee_id NOT LIKE 'UNRESOLVED:%'
        """).fetchall()

        with connection:
            for candidate in candidates:
                physical_time = datetime.fromisoformat(
                    candidate["physical_time"]
                )

                digital_time = datetime.fromisoformat(
                    candidate["digital_time"]
                )

                difference = abs(
                    digital_time - physical_time
                )

                if difference > timedelta(minutes=30):
                    continue

                evidence = connection.execute("""
                    SELECT DISTINCT e.*
                    FROM security_events e
                    JOIN alert_events ae
                        ON e.event_id = ae.event_id
                    WHERE ae.alert_id IN (?, ?)
                    ORDER BY e.timestamp, e.event_id
                """, (
                    candidate["physical_alert_id"],
                    candidate["digital_alert_id"],
                )).fetchall()

                description = (
                    "Related physical access and digital "
                    "authentication alerts involving "
                    f"{candidate['employee_id']} within "
                    "30 minutes."
                )

                resource = (
                    f"{candidate['physical_resource']} / "
                    f"{candidate['digital_resource']}"
                )

                alerts_created += save_alert(
                    connection,
                    "HYB-001",
                    evidence,
                    "HIGH",
                    description,
                    resource
                )

    return alerts_created


if __name__ == "__main__":
    initialize_database()

    print(
        "[PHY-001] New alerts:",
        detect_repeated_access_denial()
    )

    print(
        "[DIG-001] New alerts:",
        detect_brute_force()
    )

    print(
        "[HYB-001] New alerts:",
        detect_hybrid_correlation()
    )