-- How many artefacts each advisory is found in, kept in step with `finding` by every write to it.
CREATE TABLE advisory_summary (
    feed        text   NOT NULL,
    advisory_id text   NOT NULL,
    affected    bigint NOT NULL CHECK (affected > 0),
    PRIMARY KEY (feed, advisory_id)
);

CREATE INDEX advisory_summary_widest ON advisory_summary (affected DESC, feed, advisory_id);

INSERT INTO advisory_summary (feed, advisory_id, affected)
SELECT feed, advisory_id, count(DISTINCT artefact_digest)
FROM finding
GROUP BY feed, advisory_id;

GRANT SELECT, INSERT, UPDATE, DELETE ON advisory_summary TO vauban_app;
