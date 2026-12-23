-- How many pulls each serve replica refused because policy could not be asked, by the hour: what the
-- overview reads of a day across every replica. A replica writes its own hours, the latest count each
-- time.
CREATE TABLE unavailable_pull (
    replica uuid        NOT NULL,
    hour    timestamptz NOT NULL,
    pulls   bigint      NOT NULL CHECK (pulls > 0),
    PRIMARY KEY (replica, hour)
);

CREATE INDEX unavailable_pull_hour ON unavailable_pull (hour);

GRANT SELECT, INSERT, UPDATE, DELETE ON unavailable_pull TO vauban_app;
