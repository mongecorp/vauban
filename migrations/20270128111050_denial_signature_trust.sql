-- A refusal requiring a signature also keeps the issuer of the untrusted signer it names, and the
-- declared repository whose trust judged it. A denial kept before this, or by another rule, is
-- NULL; one naming a signer and no issuer reads as giving no reason.
ALTER TABLE denial
    ADD COLUMN signature_signer_issuer text NULL
        CHECK (signature_signer_issuer IS NULL OR signature_signer IS NOT NULL),
    ADD COLUMN signature_trusted_by text NULL;
