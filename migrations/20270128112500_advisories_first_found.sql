-- #625: the advisory set in force when an advisory first reached a holding under an authority.
-- Never deleted, so an advisory that goes away and comes back keeps it.
CREATE TABLE advisory_first_found (
    feed           text   NOT NULL,
    advisory_id    text   NOT NULL,
    authority      uuid   NOT NULL,
    -- 0 when it reached one before this was kept.
    first_found_in bigint NOT NULL,
    PRIMARY KEY (feed, advisory_id, authority) INCLUDE (first_found_in)
);
CREATE INDEX advisory_first_found_in ON advisory_first_found (first_found_in, feed, advisory_id);
GRANT SELECT, INSERT ON advisory_first_found TO vauban_app;

INSERT INTO advisory_first_found (feed, advisory_id, authority, first_found_in)
SELECT feed, advisory_id, authority, 0 FROM advisory_exposure;
