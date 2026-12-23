-- The signature algorithms a repository accepts, where its trust narrowed them; NULL accepts every one
-- Vauban verifies. The release before this one accepts them all.
ALTER TABLE trust_policy ADD COLUMN algorithms text[];

-- A refusal requiring a signature may name an algorithm its repository does not accept, or one not
-- read yet; each denial kept before states one of the older values.
ALTER TABLE denial
    ADD COLUMN signature_algorithm text NULL,
    DROP CONSTRAINT denial_signature_check,
    ADD CONSTRAINT denial_signature_check
        CHECK (signature IN ('unsigned', 'signed-by-untrusted', 'signed-with-untrusted-key',
                             'check-under-way', 'keys-not-verified', 'upstream-not-asked',
                             'algorithm-not-accepted', 'log-algorithm-not-accepted',
                             'algorithm-not-known')) NOT VALID;
