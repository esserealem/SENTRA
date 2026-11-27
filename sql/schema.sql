CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    timestamp TEXT NOT NULL,
    employee_id TEXT NOT NULL,
    facility_id TEXT NOT NULL,
    access_point TEXT NOT NULL,
    event_type TEXT NOT NULL,

    result TEXT NOT NULL
        CHECK (result IN ('GRANTED', 'DENIED')),

    restricted_area INTEGER NOT NULL
        CHECK (restricted_area IN (0, 1)),

    ingested_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp
ON security_events(timestamp);

CREATE INDEX IF NOT EXISTS idx_events_employee
ON security_events(employee_id);

CREATE INDEX IF NOT EXISTS idx_events_facility
ON security_events(facility_id);