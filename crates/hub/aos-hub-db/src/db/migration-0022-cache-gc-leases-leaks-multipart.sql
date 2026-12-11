-- Cache GC durable deletion leases, receipt settlement deadlines, per-location
-- quota charges, durable leak ledger, and dedicated cache multipart upload rows.

ALTER TABLE object_deletion_jobs ADD COLUMN lease_owner KEYTEXT64;
ALTER TABLE object_deletion_jobs ADD COLUMN lease_expires_at INTEGER;
ALTER TABLE object_deletion_jobs ADD COLUMN claim_epoch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE object_deletion_jobs ADD COLUMN max_claims INTEGER NOT NULL DEFAULT 30;

CREATE INDEX object_deletion_jobs_running_lease_idx
  ON object_deletion_jobs(state, lease_expires_at, job_id);

ALTER TABLE object_deletion_attempt_receipts ADD COLUMN settlement_expires_at INTEGER;
ALTER TABLE object_deletion_attempt_receipts ADD COLUMN settled_at INTEGER;

CREATE INDEX object_deletion_attempt_receipts_settlement_idx
  ON object_deletion_attempt_receipts(cache_id, settled_at, settlement_expires_at);

CREATE TABLE cache_location_quota_charges(
  cache_id INTEGER NOT NULL REFERENCES binary_caches(id) ON DELETE CASCADE,
  placement_id INTEGER NOT NULL,
  object_key KEYTEXT512 NOT NULL,
  org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE RESTRICT,
  charged_bytes INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(cache_id, placement_id, object_key),
  CHECK(charged_bytes >= 0),
  FOREIGN KEY(placement_id, cache_id) REFERENCES surface_placements(id, cache_id)
);

CREATE INDEX cache_location_quota_charges_org_idx
  ON cache_location_quota_charges(org_id, cache_id);

CREATE TABLE cache_gc_leaks(
  cache_id INTEGER NOT NULL REFERENCES binary_caches(id) ON DELETE CASCADE,
  placement_id INTEGER NOT NULL,
  object_key KEYTEXT512 NOT NULL,
  org_id INTEGER REFERENCES orgs(id) ON DELETE RESTRICT,
  job_id KEYTEXT64 NOT NULL,
  leaked_bytes INTEGER NOT NULL,
  reason KEYTEXT64 NOT NULL,
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY(cache_id, placement_id, object_key),
  CHECK(leaked_bytes >= 0),
  CHECK(length(job_id) > 0 AND length(reason) > 0),
  FOREIGN KEY(placement_id, cache_id) REFERENCES surface_placements(id, cache_id)
);

CREATE INDEX cache_gc_leaks_org_idx
  ON cache_gc_leaks(org_id, cache_id);

CREATE TABLE cache_multipart_uploads(
  ticket_id KEYTEXT64 PRIMARY KEY,
  cache_id INTEGER NOT NULL,
  placement_id INTEGER NOT NULL,
  object_key KEYTEXT512 NOT NULL,
  state KEYTEXT16 NOT NULL,
  backend_upload_id KEYTEXT512,
  create_token KEYTEXT64,
  create_dispatched_at INTEGER,
  create_expires_at INTEGER,
  create_closed_at INTEGER,
  complete_token KEYTEXT64,
  complete_dispatched_at INTEGER,
  complete_expires_at INTEGER,
  complete_closed_at INTEGER,
  declared_size INTEGER NOT NULL,
  declared_parts_count INTEGER NOT NULL DEFAULT 0,
  declared_parts_bytes INTEGER NOT NULL DEFAULT 0,
  leaked_bytes INTEGER NOT NULL DEFAULT 0,
  resource_version INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  settled_at INTEGER,
  CHECK(state IN('creating', 'ready', 'completing', 'aborting', 'completed', 'aborted', 'leaked')),
  CHECK(declared_size >= 0 AND declared_parts_count >= 0 AND declared_parts_bytes >= 0
    AND declared_parts_bytes <= declared_size AND leaked_bytes >= 0),
  CHECK((state = 'ready' AND backend_upload_id IS NOT NULL)
    OR (state = 'completing' AND backend_upload_id IS NOT NULL)
    OR state IN('creating', 'aborting', 'completed', 'aborted', 'leaked')),
  CHECK((state IN('completed', 'aborted', 'leaked') AND settled_at IS NOT NULL)
    OR (state IN('creating', 'ready', 'completing', 'aborting') AND settled_at IS NULL)),
  CHECK(state = 'leaked' OR leaked_bytes = 0),
  CHECK(resource_version > 0),
  FOREIGN KEY(ticket_id, cache_id) REFERENCES cache_write_tickets(ticket_id, cache_id),
  FOREIGN KEY(placement_id, cache_id) REFERENCES surface_placements(id, cache_id)
);

CREATE INDEX cache_multipart_uploads_cache_state_idx
  ON cache_multipart_uploads(cache_id, state, ticket_id);
