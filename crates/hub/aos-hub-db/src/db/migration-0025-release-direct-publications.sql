-- Direct single-surface testing-tier production/edge release publications and
-- channel advances. Preserves release_bundle_publications' staging-continuity
-- CHECK constraint and release_channel_advances' foreign key for every
-- promoted production release while admitting direct production/edge
-- publication and edge channel advances on single-surface non-production-tier
-- bundles.
CREATE TABLE release_direct_publications(
  bundle_digest KEYTEXT128 PRIMARY KEY REFERENCES release_bundles(bundle_digest) ON DELETE RESTRICT ON UPDATE RESTRICT,
  registry_id INTEGER NOT NULL,
  publication_id KEYTEXT64 NOT NULL,
  deployment_id KEYTEXT128 NOT NULL,
  destination KEYTEXT64 NOT NULL,
  receipt_digest KEYTEXT128 NOT NULL,
  receipt_json TEXT NOT NULL,
  committed_at INTEGER NOT NULL,
  UNIQUE(publication_id),
  UNIQUE(receipt_digest),
  FOREIGN KEY(bundle_digest, registry_id)
    REFERENCES release_bundles(bundle_digest, registry_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  FOREIGN KEY(publication_id, registry_id)
    REFERENCES registry_publications(publication_id, registry_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CHECK(destination = 'production/edge')
);

CREATE TABLE release_direct_channel_advances(
  registry_id INTEGER NOT NULL REFERENCES registries(id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  channel KEYTEXT32 NOT NULL,
  prior_generation INTEGER NOT NULL,
  new_generation INTEGER NOT NULL,
  first_partition INTEGER NOT NULL,
  last_partition INTEGER NOT NULL,
  manifest_digest KEYTEXT128 NOT NULL,
  publication_receipt_digest KEYTEXT128 NOT NULL REFERENCES release_direct_publications(receipt_digest) ON DELETE RESTRICT ON UPDATE RESTRICT,
  operation_digest KEYTEXT128 NOT NULL UNIQUE,
  receipt_json LONGTEXT NOT NULL,
  committed_at INTEGER NOT NULL,
  PRIMARY KEY(registry_id, channel, new_generation),
  CHECK(channel = 'edge'),
  CHECK(prior_generation >= 0),
  CHECK(new_generation = prior_generation + 1),
  CHECK(first_partition >= 0 AND first_partition <= last_partition AND last_partition <= 255)
);

CREATE INDEX release_direct_channel_advances_manifest_idx
  ON release_direct_channel_advances(registry_id, manifest_digest);
