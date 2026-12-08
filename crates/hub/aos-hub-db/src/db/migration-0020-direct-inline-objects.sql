-- Inline Visibility pointers retain one original per stable client operation.
-- The admission and the destination condition first issued for each required
-- placement are immutable: an InlineAuthorize replay re-signs them and never
-- recomputes a condition from a destination the original may already have
-- written. InlineCommit records the guard receipts once; a committed original
-- confirms identical receipts and refuses different ones. Object bytes,
-- provider credentials and signatures never enter this table.
CREATE TABLE direct_inline_objects(
  session_id KEYTEXT64 NOT NULL PRIMARY KEY,
  deployment_id KEYTEXT255 NOT NULL,
  principal_id KEYTEXT255 NOT NULL,
  client_operation_id KEYTEXT64 NOT NULL,
  logical_fingerprint KEYTEXT64 NOT NULL,
  publication_id KEYTEXT64 NOT NULL,
  surface_object_id INTEGER NOT NULL,
  owner_scope_key KEYTEXT64 NOT NULL,
  admission_json LONGTEXT NOT NULL,
  conditions_json LONGTEXT NOT NULL,
  state KEYTEXT16 NOT NULL,
  receipts_json LONGTEXT,
  created_at BIGINT NOT NULL,
  committed_at BIGINT,
  UNIQUE(deployment_id, principal_id, client_operation_id),
  CHECK(state IN ('authorized', 'committed')),
  CHECK(surface_object_id > 0 AND created_at > 0),
  CHECK((state = 'authorized' AND receipts_json IS NULL AND committed_at IS NULL)
     OR (state = 'committed' AND receipts_json IS NOT NULL AND committed_at IS NOT NULL
         AND committed_at >= created_at))
);
