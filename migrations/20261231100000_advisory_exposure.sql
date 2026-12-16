-- What each artefact last counted toward the advisories found in it: its holdings, by authority.
CREATE TABLE held_digest (
    digest            text   NOT NULL,
    authority         uuid   NOT NULL,
    holdings          bigint NOT NULL CHECK (holdings > 0),
    released_holdings bigint NOT NULL CHECK (released_holdings BETWEEN 0 AND holdings),
    PRIMARY KEY (digest, authority)
);

-- ...and the advisories it counted them toward.
CREATE TABLE exposed_advisory (
    digest      text NOT NULL,
    feed        text NOT NULL,
    advisory_id text NOT NULL,
    PRIMARY KEY (digest, feed, advisory_id)
);

-- The holdings each advisory reaches under each authority, of them those released; a row
-- reaching none is deleted in the transaction that brings it to none.
CREATE TABLE advisory_exposure (
    feed        text   NOT NULL,
    advisory_id text   NOT NULL,
    authority   uuid   NOT NULL,
    affected    bigint NOT NULL CHECK (affected >= 0),
    released    bigint NOT NULL CHECK (released BETWEEN 0 AND affected),
    PRIMARY KEY (authority, feed, advisory_id) INCLUDE (released, affected)
);

-- The holdings each advisory reaches under every authority, of them those released.
CREATE TABLE advisory_exposure_total (
    feed        text   NOT NULL,
    advisory_id text   NOT NULL,
    affected    bigint NOT NULL CHECK (affected >= 0),
    released    bigint NOT NULL CHECK (released BETWEEN 0 AND affected),
    PRIMARY KEY (feed, advisory_id)
);

CREATE INDEX advisory_exposure_total_most_released
    ON advisory_exposure_total (released DESC, affected DESC, feed, advisory_id);

GRANT SELECT, INSERT, UPDATE, DELETE
    ON held_digest, exposed_advisory, advisory_exposure, advisory_exposure_total TO vauban_app;
