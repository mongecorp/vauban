-- A refusal requiring a signature may now be for one made only with an untrusted key, or for one
-- whose check against a key just declared is under way. Rows kept before hold the earlier values,
-- so the widened check is not validated against them.
ALTER TABLE denial
    DROP CONSTRAINT denial_signature_check,
    ADD CONSTRAINT denial_signature_check
        CHECK (signature IN ('unsigned', 'signed-by-untrusted', 'signed-with-untrusted-key',
                             'check-under-way', 'keys-not-verified')) NOT VALID;
