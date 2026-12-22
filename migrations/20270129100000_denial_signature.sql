-- A refusal requiring a signature keeps why none was trusted. A denial kept before this, or by
-- another rule, is NULL.
ALTER TABLE denial
    ADD COLUMN signature text NULL
        CHECK (signature IN ('unsigned', 'signed-by-untrusted', 'keys-not-verified'));
