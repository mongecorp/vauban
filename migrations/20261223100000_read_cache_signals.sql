-- What each serve replica's read cache did, by the hour: the hits, evictions and bypasses the
-- settings read of a day across every replica. A replica writes its own hours, the latest count
-- each time.
CREATE TABLE read_cache_signal (
    replica   uuid        NOT NULL,
    hour      timestamptz NOT NULL,
    hits      bigint      NOT NULL CHECK (hits >= 0),
    evictions bigint      NOT NULL CHECK (evictions >= 0),
    bypasses  bigint      NOT NULL CHECK (bypasses >= 0),
    PRIMARY KEY (replica, hour)
);

CREATE INDEX read_cache_signal_hour ON read_cache_signal (hour);

GRANT SELECT, INSERT, UPDATE, DELETE ON read_cache_signal TO vauban_app;
