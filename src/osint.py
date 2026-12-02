import argparse
import csv
import json
import re
import sqlite3

from pathlib import Path
from datetime import date, datetime, timezone
from contextlib import closing
from urllib.request import Request, urlopen


CISA_URL = (
    "https://www.cisa.gov/sites/default/files/"
    "feeds/known_exploited_vulnerabilities.json"
)

BASE_DIR = Path(__file__).resolve().parent.parent

DEFAULT_DB = (
    BASE_DIR / "data" / "processed" /
    "generated" / "demo" / "sentra.db"
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS threat_intelligence (
    cve_id TEXT PRIMARY KEY NOT NULL,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    vulnerability_name TEXT NOT NULL,
    date_added TEXT NOT NULL,
    due_date TEXT NOT NULL,
    description TEXT NOT NULL,
    required_action TEXT NOT NULL,
    ransomware_use TEXT NOT NULL,
    forensic_triage TEXT,
    cwes TEXT,
    notes TEXT,
    catalog_version TEXT NOT NULL,
    catalog_released_at TEXT NOT NULL,
    retrieved_at TEXT NOT NULL
);
"""

INSERT_SQL = """
INSERT INTO threat_intelligence VALUES (
    :cve_id,
    :vendor,
    :product,
    :vulnerability_name,
    :date_added,
    :due_date,
    :description,
    :required_action,
    :ransomware_use,
    :forensic_triage,
    :cwes,
    :notes,
    :catalog_version,
    :catalog_released_at,
    :retrieved_at
);
"""


def fetch_catalog():
    request = Request(
        CISA_URL,
        headers={
            "User-Agent": "SENTRA-Security-Analytics/1.0",
            "Accept": "application/json"
        }
    )

    with urlopen(request, timeout=30) as response:
        return json.load(response)


def required_text(record, field):
    value = record.get(field)

    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Invalid field: {field}")

    return value.strip()


def normalize_catalog(catalog):
    version = required_text(catalog, "catalogVersion")
    released_at = required_text(catalog, "dateReleased")

    datetime.fromisoformat(released_at)

    retrieved_at = datetime.now(timezone.utc).isoformat()

    vulnerabilities = catalog.get("vulnerabilities")

    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        raise ValueError("Empty or invalid vulnerability catalog.")

    if catalog.get("count", len(vulnerabilities)) != len(vulnerabilities):
        raise ValueError("Catalog record count mismatch.")

    records = []
    seen_cves = set()

    for item in vulnerabilities:
        cve_id = required_text(item, "cveID")

        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
            raise ValueError(f"Invalid CVE: {cve_id}")

        if cve_id in seen_cves:
            raise ValueError(f"Duplicate CVE: {cve_id}")

        seen_cves.add(cve_id)

        date_added = required_text(item, "dateAdded")
        due_date = required_text(item, "dueDate")

        date.fromisoformat(date_added)
        date.fromisoformat(due_date)

        cwes = item.get("cwes") or []

        if not isinstance(cwes, list) or not all(
            isinstance(cwe, str) for cwe in cwes
        ):
            raise ValueError(f"Invalid CWE data: {cve_id}")

        records.append({
            "cve_id": cve_id,
            "vendor": required_text(item, "vendorProject"),
            "product": required_text(item, "product"),
            "vulnerability_name": required_text(
                item, "vulnerabilityName"
            ),
            "date_added": date_added,
            "due_date": due_date,
            "description": required_text(
                item, "shortDescription"
            ),
            "required_action": required_text(
                item, "requiredAction"
            ),
            "ransomware_use": required_text(
                item, "knownRansomwareCampaignUse"
            ),
            "forensic_triage": item.get("forensicTriage") or "",
            "cwes": ", ".join(cwes),
            "notes": item.get("notes") or "",
            "catalog_version": version,
            "catalog_released_at": released_at,
            "retrieved_at": retrieved_at
        })

    return records


def store_catalog(records, db_path):
    if not db_path.is_file():
        raise FileNotFoundError(
            f"SENTRA database not found: {db_path}"
        )

    with closing(sqlite3.connect(db_path)) as connection:
        with connection:
            connection.execute(SCHEMA)

            before = connection.execute(
                "SELECT COUNT(*) FROM threat_intelligence"
            ).fetchone()[0]

            # Replace the previous catalog atomically.
            connection.execute(
                "DELETE FROM threat_intelligence"
            )

            connection.executemany(INSERT_SQL, records)

            after = connection.execute(
                "SELECT COUNT(*) FROM threat_intelligence"
            ).fetchone()[0]

    return before, after


def export_catalog(db_path):
    output_dir = db_path.parent / "reporting"
    output_dir.mkdir(parents=True, exist_ok=True)

    output_path = output_dir / "threat_intelligence.csv"
    temporary_path = output_path.with_suffix(".tmp")

    with closing(sqlite3.connect(db_path)) as connection:
        connection.row_factory = sqlite3.Row

        cursor = connection.execute("""
            SELECT *
            FROM threat_intelligence
            ORDER BY date_added DESC, cve_id
        """)

        rows = cursor.fetchall()
        columns = [column[0] for column in cursor.description]

    with temporary_path.open(
        "w", encoding="utf-8-sig", newline=""
    ) as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(dict(row) for row in rows)

    temporary_path.replace(output_path)

    return output_path


def main():
    parser = argparse.ArgumentParser(
        description="SENTRA OSINT intelligence pipeline"
    )

    parser.add_argument(
        "--db",
        type=Path,
        default=DEFAULT_DB
    )

    args = parser.parse_args()

    db_path = args.db.resolve()

    print("=" * 50)
    print("SENTRA - OSINT Threat Intelligence")
    print("=" * 50)

    catalog = fetch_catalog()

    print("[SOURCE] CISA KEV")
    print(f"[CATALOG] Version: {catalog['catalogVersion']}")
    print(f"[EXTRACT] Vulnerabilities: {len(catalog['vulnerabilities'])}")

    records = normalize_catalog(catalog)

    print(f"[VALIDATION] Valid records: {len(records)}")

    before, after = store_catalog(records, db_path)

    print(f"[DATABASE] Previous records: {before}")
    print(f"[DATABASE] Current records: {after}")

    output_path = export_catalog(db_path)

    print(f"[EXPORT] {output_path}")
    print("=" * 50)
    print("Threat intelligence updated successfully.")
    print("=" * 50)


if __name__ == "__main__":
    main()