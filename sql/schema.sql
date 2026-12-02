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

    account_id TEXT,

    ingested_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp
ON security_events(timestamp);

CREATE INDEX IF NOT EXISTS idx_events_employee
ON security_events(employee_id);

CREATE INDEX IF NOT EXISTS idx_events_facility
ON security_events(facility_id);

CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id TEXT PRIMARY KEY NOT NULL,
    rule_id TEXT NOT NULL,
    employee_id TEXT NOT NULL,
    facility_id TEXT NOT NULL,
    access_point TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    description TEXT NOT NULL,
    first_event_at TEXT NOT NULL,
    last_event_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN'
        CHECK (status IN ('OPEN', 'INVESTIGATING', 'RESOLVED', 'DISMISSED')),
    detected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS alert_events (
    alert_id TEXT NOT NULL,
    event_id TEXT NOT NULL,

    PRIMARY KEY (alert_id, event_id),

    FOREIGN KEY (alert_id)
        REFERENCES security_alerts(alert_id),

    FOREIGN KEY (event_id)
        REFERENCES security_events(event_id)
);

CREATE TABLE IF NOT EXISTS digital_accounts (
    account_id TEXT PRIMARY KEY NOT NULL,
    employee_id TEXT NOT NULL,
    registered_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP
);