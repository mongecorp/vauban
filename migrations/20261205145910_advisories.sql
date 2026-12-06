-- SAD §4.4.3: one advisory set per sync, current once committed; an interrupted sync resumes its open set.
CREATE TABLE advisory_set (
    version      bigint      PRIMARY KEY CHECK (version > 0),
    committed_at timestamptz NULL
);

-- VFR-11: when each feed was last refreshed, because a stale feed is a silent failure.
CREATE TABLE feed (
    name              text        PRIMARY KEY,
    last_refreshed_at timestamptz NOT NULL
);

-- VADR-011: the record as the feed asserted it, tagged with the set that last changed it.
CREATE TABLE advisory (
    feed           text        NOT NULL,
    id             text        NOT NULL,
    modified       timestamptz NOT NULL,
    aliases        text[]      NOT NULL,
    document       jsonb       NOT NULL,
    changed_in_set bigint      NOT NULL REFERENCES advisory_set (version),
    PRIMARY KEY (feed, id)
);

CREATE INDEX advisory_changed_in_set ON advisory (changed_in_set);

-- SAD §4.4.1: ranges normalised out of the record, keyed as component is, for candidate selection.
CREATE TABLE advisory_range (
    feed          text NOT NULL,
    advisory_id   text NOT NULL,
    ecosystem     text NOT NULL,
    package       text NOT NULL,
    introduced    text NOT NULL,
    fixed         text NULL,
    last_affected text NULL,
    CHECK (fixed IS NULL OR last_affected IS NULL),
    FOREIGN KEY (feed, advisory_id) REFERENCES advisory (feed, id) ON DELETE CASCADE
);

CREATE INDEX advisory_range_package ON advisory_range (ecosystem, package);
CREATE INDEX advisory_range_advisory ON advisory_range (feed, advisory_id);

GRANT SELECT, INSERT, UPDATE ON advisory_set, feed, advisory TO vauban_app;
GRANT SELECT, INSERT, DELETE ON advisory_range TO vauban_app;
