-- The bundle a provenance claim was read from, and whether it verifies as an attestation against the
-- trusted root: who signed it, or why its signature does not hold. A claim kept before this has
-- neither, and counts as unverified until it is read again.
ALTER TABLE provenance_claim
    ADD COLUMN bundle_digest text,
    ADD COLUMN trusted_root text,
    ADD COLUMN identity     text,
    ADD COLUMN issuer       text,
    ADD COLUMN refusal      text,
    ADD COLUMN detail       text;

-- What a claim states is never rewritten: only what its signature came to.
GRANT UPDATE (bundle_digest, trusted_root, identity, issuer, refusal, detail)
    ON provenance_claim TO vauban_app;

-- `maintain` reads again what is attached to images, so the claims kept before are verified.
DO $$
BEGIN
    IF to_regclass('attached_reading') IS NOT NULL THEN
        DELETE FROM attached_reading;
    END IF;
END
$$;

-- A refusal requiring provenance keeps why none counted, naming the attestation that came closest.
-- A denial kept before this, or by another rule, is NULL.
ALTER TABLE denial ADD COLUMN provenance jsonb NULL;
