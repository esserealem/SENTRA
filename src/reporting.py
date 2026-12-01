import argparse
import csv
import sqlite3

from pathlib import Path
from contextlib import closing


BASE_DIR = Path(__file__).resolve().parent.parent

DEFAULT_DB = BASE_DIR / "data" / "processed" / "sentra.db"


REPORTS = {

    "events.csv": """
        SELECT
            event_id,
            timestamp,
            DATE(timestamp) AS event_date,
            CAST(STRFTIME('%H', timestamp) AS INTEGER)
                AS event_hour,
            employee_id,
            account_id,
            facility_id,
            access_point AS resource,
            event_type,

            CASE
                WHEN event_type = 'CARD_SCAN'
                    THEN 'Physical'
                WHEN event_type = 'LOGIN'
                    THEN 'Digital'
            END AS security_domain,

            result,
            restricted_area,

            CASE
                WHEN result = 'DENIED' THEN 1
                ELSE 0
            END AS denied_flag,

            CASE
                WHEN employee_id LIKE 'UNRESOLVED:%'
                    THEN 'Unresolved'
                WHEN event_type = 'LOGIN'
                    THEN 'Registered'
                ELSE 'Physical identity'
            END AS identity_status

        FROM security_events
        ORDER BY timestamp, event_id
    """,

    "alerts.csv": """
        SELECT
            a.alert_id,
            a.rule_id,

            CASE
                WHEN a.rule_id = 'PHY-001'
                    THEN 'Physical'
                WHEN a.rule_id = 'DIG-001'
                    THEN 'Digital'
                WHEN a.rule_id = 'HYB-001'
                    THEN 'Hybrid'
                ELSE 'Other'
            END AS security_domain,

            a.employee_id,
            a.facility_id,
            a.access_point AS resource,
            a.severity,
            a.description,
            a.status,
            a.first_event_at,
            a.last_event_at,
            DATE(a.last_event_at) AS alert_date,
            a.detected_at,

            (
                SELECT COUNT(*)
                FROM alert_events ae
                WHERE ae.alert_id = a.alert_id
            ) AS evidence_count

        FROM security_alerts a
        ORDER BY a.last_event_at, a.alert_id
    """,

    "alert_evidence.csv": """
        SELECT
            alert_id,
            event_id
        FROM alert_events
        ORDER BY alert_id, event_id
    """,

    "accounts.csv": """
        SELECT
            account_id,
            employee_id,
            registered_at
        FROM digital_accounts
        ORDER BY account_id
    """,

    "daily_activity.csv": """
        SELECT
            DATE(timestamp) AS event_date,
            facility_id,

            CASE
                WHEN event_type = 'CARD_SCAN'
                    THEN 'Physical'
                WHEN event_type = 'LOGIN'
                    THEN 'Digital'
            END AS security_domain,

            COUNT(*) AS total_events,

            SUM(
                CASE WHEN result = 'GRANTED'
                    THEN 1 ELSE 0
                END
            ) AS successful_events,

            SUM(
                CASE WHEN result = 'DENIED'
                    THEN 1 ELSE 0
                END
            ) AS denied_events,

            SUM(
                CASE
                    WHEN employee_id LIKE 'UNRESOLVED:%'
                        THEN 1
                    ELSE 0
                END
            ) AS unresolved_events,

            ROUND(
                100.0 * SUM(
                    CASE WHEN result = 'DENIED'
                        THEN 1 ELSE 0
                    END
                ) / COUNT(*),
                2
            ) AS denial_rate

        FROM security_events

        GROUP BY
            event_date,
            facility_id,
            security_domain

        ORDER BY
            event_date,
            facility_id,
            security_domain
    """
}


def export_query(connection, query, destination):
    cursor = connection.execute(query)

    headers = [
        column[0]
        for column in cursor.description
    ]

    rows = cursor.fetchall()

    with open(
        destination,
        "w",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.writer(file)

        writer.writerow(headers)
        writer.writerows(rows)

    return len(rows)


def export_reports(db_path):
    db_path = Path(db_path).resolve()

    if not db_path.is_file():
        raise FileNotFoundError(
            f"Database not found: {db_path}"
        )

    output = db_path.parent / "reporting"
    output.mkdir(parents=True, exist_ok=True)

    database_uri = db_path.as_uri() + "?mode=ro"

    print("=" * 50)
    print("SENTRA - SQL Analytics and Reporting")
    print("=" * 50)

    print(f"[DATABASE] {db_path}")

    with closing(
        sqlite3.connect(database_uri, uri=True)
    ) as connection:

        connection.execute("BEGIN")

        for filename, query in REPORTS.items():
            destination = output / filename

            count = export_query(
                connection,
                query,
                destination
            )

            print(f"[EXPORT] {filename}: {count} records")

    print(f"[OUTPUT] {output}")

    print("=" * 50)
    print("Reporting datasets exported successfully.")
    print("=" * 50)


def main():
    parser = argparse.ArgumentParser(
        description="Export SENTRA reporting datasets."
    )

    parser.add_argument(
        "--db",
        type=Path,
        default=DEFAULT_DB,
        help="Path to a SENTRA SQLite database"
    )

    args = parser.parse_args()

    export_reports(args.db)


if __name__ == "__main__":
    main()