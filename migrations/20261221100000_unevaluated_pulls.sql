-- How many pulls each serve replica served without a verdict, by the hour: what the overview
-- reads of a day across every replica. A replica writes its own hours, the latest count each time.
CREATE TABLE unevaluated_pull (
    replica uuid        NOT NULL,
    hour    timestamptz NOT NULL,
    pulls   bigint      NOT NULL CHECK (pulls > 0),
    PRIMARY KEY (replica, hour)
);

CREATE INDEX unevaluated_pull_hour ON unevaluated_pull (hour);

GRANT SELECT, INSERT, UPDATE, DELETE ON unevaluated_pull TO vauban_app;
