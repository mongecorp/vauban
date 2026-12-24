-- What a remote last learnt from its upstream of where a tag points, and when a read last asked
-- for it to be learnt again: the one ask, and the one worker, per interval.
CREATE TABLE upstream_tag (
    repository_id    uuid        NOT NULL REFERENCES repository (id),
    tag              text        NOT NULL,
    upstream_digest  text        NULL,
    checked_at       timestamptz NOT NULL,
    refresh_asked_at timestamptz NULL,
    refreshing_since timestamptz NULL,
    retry_after      timestamptz NULL,
    PRIMARY KEY (repository_id, tag)
);

GRANT SELECT, INSERT, UPDATE ON upstream_tag TO vauban_app;
