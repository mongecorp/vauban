-- Whether the bundle a provenance claim was read from verifies as an attestation against the
-- trusted root: who signed it, or why its signature does not hold. A claim kept before this has
-- neither, and counts as unverified until it is read again.
ALTER TABLE provenance_claim
    ADD COLUMN trusted_root text,
    ADD COLUMN identity     text,
    ADD COLUMN issuer       text,
    ADD COLUMN refusal      text,
    ADD COLUMN detail       text;

GRANT UPDATE ON provenance_claim TO vauban_app;

-- `maintain` reads again what is attached to images, so the claims kept before are verified.
DO $$
BEGIN
    IF to_regclass('attached_reading') IS NOT NULL THEN
        DELETE FROM attached_reading;
    END IF;
END
$$;
