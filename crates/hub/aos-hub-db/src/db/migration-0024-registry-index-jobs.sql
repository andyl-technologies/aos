-- Durable post-publish registry index job tracking for deterministic index convergence.
CREATE TABLE registry_index_jobs(
  id KEYTEXT64 PRIMARY KEY,
  registry_id INTEGER NOT NULL REFERENCES registries(id) ON DELETE CASCADE,
  target_publication_id KEYTEXT64,
  target_commit_oid KEYTEXT64,
  state KEYTEXT16 NOT NULL DEFAULT 'pending',
  error_message LONGTEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  completed_at INTEGER,
  CHECK(state IN ('pending', 'running', 'succeeded', 'failed')),
  CHECK(created_at >= 0 AND updated_at >= created_at),
  CHECK((state IN ('pending', 'running') AND completed_at IS NULL)
     OR (state IN ('succeeded', 'failed') AND completed_at IS NOT NULL AND completed_at >= created_at)),
  CHECK(state <> 'succeeded' OR error_message IS NULL),
  CHECK(state <> 'failed' OR error_message IS NOT NULL)
);

CREATE INDEX registry_index_jobs_registry_idx ON registry_index_jobs(
  registry_id,
  created_at,
  id
);

CREATE INDEX registry_index_jobs_publication_idx ON registry_index_jobs(
  registry_id,
  target_publication_id,
  created_at,
  id
);
