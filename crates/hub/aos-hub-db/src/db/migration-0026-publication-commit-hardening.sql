-- Publication commit indexing, abandoned-publication activity tracking, and
-- legacy pointer restore backup tracking.

CREATE INDEX registry_publication_objects_kind_idx
  ON registry_publication_objects(publication_id, object_kind, surface_object_id);

CREATE INDEX direct_upload_sessions_publication_state_idx
  ON direct_upload_sessions(publication_id, state);

ALTER TABLE registry_publications ADD COLUMN last_activity_at INTEGER;

CREATE TABLE registry_publication_pointer_backups(
  publication_id KEYTEXT64 NOT NULL REFERENCES registry_publications(publication_id) ON DELETE CASCADE,
  placement_id INTEGER NOT NULL REFERENCES surface_placements(id) ON DELETE CASCADE,
  backup_path KEYTEXT512 NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(publication_id, placement_id, backup_path)
);
