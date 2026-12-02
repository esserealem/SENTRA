import csv
import sqlite3

from pathlib import Path
from contextlib import closing


BASE_DIR = Path(__file__).resolve().parent.parent

DB_PATH = BASE_DIR / "data" / "processed" / "sentra.db"
SCHEMA_PATH = BASE_DIR / "sql" / "schema.sql"

REGISTRY_PATH = (
    BASE_DIR / "data" / "reference" / "identity_registry.csv"
)


def initialize_database(db_path=None):
    db_path = Path(db_path) if db_path is not None else DB_PATH

    db_path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(db_path if db_path is not None else DB_PATH)) as connection:
        with connection:
            schema = SCHEMA_PATH.read_text(encoding="utf-8")
            connection.executescript(schema)

            columns = {
                row[1]
                for row in connection.execute(
                    "PRAGMA table_info(security_events)"
                )
            }

            if "account_id" not in columns:
                connection.execute("""
                    ALTER TABLE security_events
                    ADD COLUMN account_id TEXT
                """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_events_account
                ON security_events(account_id)
            """)


def sync_identity_registry(file_path=REGISTRY_PATH, db_path=None):
    mappings = {}

    with open(
        file_path, "r", encoding="utf-8-sig", newline=""
    ) as file:
        reader = csv.DictReader(file)

        required = {"account_id", "employee_id"}

        if not required.issubset(reader.fieldnames or []):
            raise ValueError("Invalid identity registry headers")

        for row in reader:
            account = (row.get("account_id") or "").strip()
            employee = (row.get("employee_id") or "").strip()

            if not account or not employee:
                raise ValueError("Invalid identity registry record")

            if employee.upper().startswith("UNRESOLVED:"):
                raise ValueError("Reserved identity prefix")

            if account in mappings and mappings[account] != employee:
                raise ValueError(
                    f"Conflicting account mapping: {account}"
                )

            mappings[account] = employee

    with closing(sqlite3.connect(db_path if db_path is not None else DB_PATH)) as connection:
        with connection:
            for account, employee in mappings.items():
                connection.execute("""
                    INSERT INTO digital_accounts (
                        account_id, employee_id
                    )
                    VALUES (?, ?)
                    ON CONFLICT(account_id) DO NOTHING
                """, (account, employee))

                stored = connection.execute("""
                    SELECT employee_id
                    FROM digital_accounts
                    WHERE account_id = ?
                """, (account,)).fetchone()

                if stored[0] != employee:
                    raise ValueError(
                        f"Existing mapping conflict: {account}"
                    )

        return dict(connection.execute("""
            SELECT account_id, employee_id
            FROM digital_accounts
        """).fetchall())


def insert_events(events, db_path=None):
    query = """
        INSERT INTO security_events (
            event_id,
            timestamp,
            employee_id,
            facility_id,
            access_point,
            event_type,
            result,
            restricted_area,
            account_id
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(event_id) DO NOTHING
    """

    inserted = 0

    with closing(sqlite3.connect(db_path if db_path is not None else DB_PATH)) as connection:
        with connection:
            for event in events:
                values = (
                    event["event_id"],
                    event["timestamp"],
                    event["employee_id"],
                    event["facility_id"],
                    event["access_point"],
                    event["event_type"],
                    event["result"],
                    event["restricted_area"],
                    event.get("account_id"),
                )

                cursor = connection.execute(query, values)

                if cursor.rowcount == 1:
                    inserted += 1
                    continue

                existing = connection.execute("""
                    SELECT event_id, timestamp, employee_id,
                           facility_id, access_point,
                           event_type, result,
                           restricted_area, account_id
                    FROM security_events
                    WHERE event_id = ?
                """, (event["event_id"],)).fetchone()

                if existing == values:
                    continue

                # Backfill account IDs from the original logs
                # when migrating the previous database.
                if (
                    existing[:-1] == values[:-1]
                    and existing[-1] is None
                    and values[-1] is not None
                    and event["event_type"] == "LOGIN"
                ):
                    connection.execute("""
                        UPDATE security_events
                        SET account_id = ?
                        WHERE event_id = ?
                    """, (
                        event["account_id"],
                        event["event_id"],
                    ))
                    continue

                raise ValueError(
                    f"Conflicting event ID: {event['event_id']}"
                )

    return inserted


def count_events(db_path=None):
    with closing(sqlite3.connect(db_path if db_path is not None else DB_PATH)) as connection:
        result = connection.execute(
            "SELECT COUNT(*) FROM security_events"
        ).fetchone()

        return result[0]