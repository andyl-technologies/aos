-- Formal promotion state, promotion permission deadline, and owner-fenced
-- durable reaper leases for direct uploads (UP-2, UP-5).
ALTER TABLE direct_upload_sessions
  ADD COLUMN promotion_state KEYTEXT16 NOT NULL DEFAULT 'none'
    CHECK(promotion_state IN ('none', 'promoting', 'committed', 'rolled_back'));
ALTER TABLE direct_upload_sessions
  ADD COLUMN promotion_deadline BIGINT
    CHECK(promotion_deadline IS NULL OR promotion_deadline > 0);
ALTER TABLE direct_upload_sessions
  ADD COLUMN reaper_owner KEYTEXT64;
ALTER TABLE direct_upload_sessions
  ADD COLUMN reaper_lease_expires_at BIGINT
    CHECK(reaper_lease_expires_at IS NULL OR reaper_lease_expires_at > 0);

ALTER TABLE native_direct_uploads
  ADD COLUMN reaper_owner KEYTEXT64;
ALTER TABLE native_direct_uploads
  ADD COLUMN reaper_lease_expires_at BIGINT
    CHECK(reaper_lease_expires_at IS NULL OR reaper_lease_expires_at > 0);
