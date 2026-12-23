-- A refusal requiring a signature keeps why none was trusted, and the untrusted signer it names.
-- A denial kept before this, or by another rule, is NULL.
ALTER TABLE denial
    ADD COLUMN signature text NULL
        CHECK (signature IN ('unsigned', 'signed-by-untrusted', 'keys-not-verified')),
    ADD COLUMN signature_signer text NULL
        CHECK ((signature = 'signed-by-untrusted') = (signature_signer IS NOT NULL));
