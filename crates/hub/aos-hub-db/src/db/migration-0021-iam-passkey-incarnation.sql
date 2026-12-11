-- Bind WebAuthn passkey credentials to the registering user incarnation,
-- retain soft-deleted passkey rows so removed credential IDs keep their
-- monotonic signature-counter floor, and record explicit terminal expiry
-- timestamps on control-plane plans.
ALTER TABLE webauthn_credentials ADD COLUMN owner_incarnation KEYTEXT64
    CHECK(owner_incarnation IS NULL OR LENGTH(owner_incarnation) = 36);
ALTER TABLE webauthn_credentials ADD COLUMN deleted_at INTEGER;

ALTER TABLE topology_plans ADD COLUMN expired_at INTEGER;
