-- The images held whose upstream could not be asked what is attached to them, for as long as they
-- are held.
CREATE TABLE attachments_to_ask (
    repository_id uuid        NOT NULL,
    artefact_id   uuid        NOT NULL,
    since         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (artefact_id, repository_id),
    FOREIGN KEY (repository_id, artefact_id)
        REFERENCES manifest (repository_id, artefact_id) ON DELETE CASCADE
);

GRANT SELECT, INSERT ON attachments_to_ask TO vauban_app;

-- A refusal requiring a signature may now be for an image whose upstream could not be asked for
-- one. Rows kept before hold the earlier values, so the widened check is not validated against them.
ALTER TABLE denial
    DROP CONSTRAINT denial_signature_check,
    ADD CONSTRAINT denial_signature_check
        CHECK (signature IN ('unsigned', 'signed-by-untrusted', 'signed-with-untrusted-key',
                             'check-under-way', 'keys-not-verified', 'upstream-not-asked')) NOT VALID;
