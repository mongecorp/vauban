-- When the upstream of an image was last to be asked again what is attached to it, moved as the ask
-- is recorded: an upstream that fails is asked no more often than one that answers.
CREATE TABLE attachments_asked_again (
    repository_id uuid        NOT NULL,
    artefact_id   uuid        NOT NULL,
    asked_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (artefact_id, repository_id),
    FOREIGN KEY (repository_id, artefact_id)
        REFERENCES manifest (repository_id, artefact_id) ON DELETE CASCADE
);

GRANT SELECT, INSERT, UPDATE ON attachments_asked_again TO vauban_app;

-- An upstream asked again that answers has nothing left to be asked.
GRANT DELETE ON attachments_to_ask TO vauban_app;
