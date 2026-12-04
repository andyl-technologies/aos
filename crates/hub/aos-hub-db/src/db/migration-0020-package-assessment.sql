-- Normalized package assessment inventories, scans, heads, advisory cache,
-- alerts, recurring schedules, and time-bounded security dispositions.

CREATE TABLE assessment_inventories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    registry_id INTEGER NOT NULL REFERENCES registries(id) ON DELETE CASCADE,
    inventory_digest KEYTEXT128 NOT NULL,
    revision INTEGER NOT NULL,
    subject_count INTEGER NOT NULL,
    subjects_json LONGTEXT NOT NULL,
    admitted_at INTEGER NOT NULL,
    UNIQUE (registry_id, inventory_digest),
    UNIQUE (registry_id, revision),
    CHECK (revision > 0 AND subject_count >= 0)
);

CREATE TABLE assessment_scans (
    scan_id KEYTEXT64 PRIMARY KEY,
    registry_id INTEGER NOT NULL REFERENCES registries(id) ON DELETE CASCADE,
    inventory_id INTEGER NOT NULL REFERENCES assessment_inventories(id) ON DELETE CASCADE,
    profiles_json KEYTEXT255 NOT NULL,
    state KEYTEXT32 NOT NULL,
    requested_by KEYTEXT255 NOT NULL,
    idempotency_key KEYTEXT128,
    assessment_digest KEYTEXT128,
    result_json LONGTEXT,
    summary_updates INTEGER NOT NULL DEFAULT 0,
    summary_vulns INTEGER NOT NULL DEFAULT 0,
    summary_coverage_gaps INTEGER NOT NULL DEFAULT 0,
    error_summary TEXT,
    created_at INTEGER NOT NULL,
    started_at INTEGER,
    completed_at INTEGER,
    CHECK (state IN ('queued', 'running', 'completed', 'failed', 'cancelled'))
);

CREATE UNIQUE INDEX assessment_scans_idempotency_idx
    ON assessment_scans (registry_id, idempotency_key);

CREATE INDEX assessment_scans_registry_created_idx
    ON assessment_scans (registry_id, created_at, scan_id);

CREATE TABLE assessment_heads (
    registry_id INTEGER NOT NULL REFERENCES registries(id) ON DELETE CASCADE,
    subject_ref KEYTEXT255 NOT NULL,
    package_name KEYTEXT255 NOT NULL,
    current_version KEYTEXT128 NOT NULL,
    profile KEYTEXT32 NOT NULL,
    scan_id KEYTEXT64 NOT NULL REFERENCES assessment_scans(scan_id) ON DELETE CASCADE,
    assessment_digest KEYTEXT128 NOT NULL,
    coverage_state KEYTEXT32 NOT NULL,
    update_count INTEGER NOT NULL DEFAULT 0,
    vulnerability_count INTEGER NOT NULL DEFAULT 0,
    highest_severity KEYTEXT32 NOT NULL DEFAULT 'unknown',
    evaluated_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (registry_id, subject_ref, profile),
    CHECK (profile IN ('updates', 'vulnerabilities')),
    CHECK (coverage_state IN ('complete', 'partial', 'stale', 'failed', 'unassessed'))
);

CREATE TABLE assessment_advisory_cache (
    provider KEYTEXT32 NOT NULL,
    advisory_id KEYTEXT128 NOT NULL,
    severity KEYTEXT32 NOT NULL,
    known_exploited INTEGER NOT NULL DEFAULT 0,
    record_json LONGTEXT NOT NULL,
    fetched_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (provider, advisory_id)
);

CREATE TABLE assessment_alerts (
    alert_id KEYTEXT64 PRIMARY KEY,
    registry_id INTEGER NOT NULL REFERENCES registries(id) ON DELETE CASCADE,
    subject_ref KEYTEXT255 NOT NULL,
    profile KEYTEXT32 NOT NULL,
    finding_key KEYTEXT255 NOT NULL,
    severity KEYTEXT32 NOT NULL,
    state KEYTEXT32 NOT NULL,
    title TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    resolved_at INTEGER,
    acknowledged_by KEYTEXT255,
    acknowledged_at INTEGER,
    acknowledgement_note TEXT,
    revision INTEGER NOT NULL DEFAULT 1,
    last_scan_id KEYTEXT64 NOT NULL REFERENCES assessment_scans(scan_id) ON DELETE CASCADE,
    UNIQUE (registry_id, subject_ref, profile, finding_key),
    CHECK (state IN ('open', 'acknowledged', 'resolved')),
    CHECK (revision > 0)
);

CREATE INDEX assessment_alerts_registry_state_idx
    ON assessment_alerts (registry_id, state, alert_id);

CREATE TABLE assessment_schedules (
    schedule_id KEYTEXT64 PRIMARY KEY,
    registry_id INTEGER NOT NULL REFERENCES registries(id) ON DELETE CASCADE,
    name KEYTEXT128 NOT NULL,
    profiles_json KEYTEXT255 NOT NULL,
    interval_seconds INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    service_account_id INTEGER REFERENCES service_accounts(id) ON DELETE SET NULL,
    next_due_at INTEGER NOT NULL,
    last_run_at INTEGER,
    last_scan_id KEYTEXT64,
    revision INTEGER NOT NULL DEFAULT 1,
    created_by KEYTEXT255 NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (registry_id, name),
    CHECK (interval_seconds >= 300 AND interval_seconds <= 2592000),
    CHECK (revision > 0)
);

CREATE INDEX assessment_schedules_due_idx
    ON assessment_schedules (enabled, next_due_at, schedule_id);

CREATE TABLE assessment_dispositions (
    disposition_id KEYTEXT64 PRIMARY KEY,
    registry_id INTEGER NOT NULL REFERENCES registries(id) ON DELETE CASCADE,
    subject_ref KEYTEXT255 NOT NULL,
    advisory_id KEYTEXT128 NOT NULL,
    decision KEYTEXT32 NOT NULL,
    justification TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    reviewed_by KEYTEXT255 NOT NULL,
    reviewed_at INTEGER NOT NULL,
    revoked_at INTEGER,
    CHECK (decision IN ('not-affected', 'mitigated', 'accepted-risk'))
);

CREATE INDEX assessment_dispositions_registry_idx
    ON assessment_dispositions (registry_id, revoked_at, expires_at, disposition_id);
