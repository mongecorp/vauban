-- The composition facts version each artefact's findings were matched against: verdicts key on
-- it, so findings that land after a verdict make that verdict unreachable.
CREATE TABLE findings_matched (
    artefact_digest text   PRIMARY KEY,
    facts_version   bigint NOT NULL
);

GRANT SELECT, INSERT, UPDATE ON findings_matched TO vauban_app;
