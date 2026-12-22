-- #914: the severity a feed states of each advisory, and how many of the holdings it reaches a fix
-- is published for, beside the counts a page already reads.
ALTER TABLE exposed_advisory
    ADD COLUMN severity text    NULL,
    -- NULL while only a release that did not keep it has counted the artefact.
    ADD COLUMN is_fixed boolean NULL;
CREATE INDEX exposed_advisory_unknown ON exposed_advisory (digest) WHERE is_fixed IS NULL;

ALTER TABLE advisory_exposure
    ADD COLUMN severity text   NULL,
    ADD COLUMN fixed    bigint NOT NULL DEFAULT 0;
ALTER TABLE advisory_exposure
    DROP CONSTRAINT advisory_exposure_pkey,
    ADD CONSTRAINT advisory_exposure_pkey PRIMARY KEY (authority, feed, advisory_id)
        INCLUDE (released, affected, severity, fixed);

ALTER TABLE advisory_exposure_total
    ADD COLUMN severity text   NULL,
    ADD COLUMN fixed    bigint NOT NULL DEFAULT 0;
DROP INDEX advisory_exposure_total_most_released;
CREATE INDEX advisory_exposure_total_most_released
    ON advisory_exposure_total (released DESC, affected DESC, feed, advisory_id)
    INCLUDE (severity, fixed);
