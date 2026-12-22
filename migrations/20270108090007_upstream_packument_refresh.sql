-- When a read last asked for a package's upstream document to be read again, and since when a
-- worker has been reading it: the one ask, and the one worker, per interval.
ALTER TABLE upstream_packument
    ADD COLUMN refresh_asked_at timestamptz NULL,
    ADD COLUMN refreshing_since timestamptz NULL;

-- A version a remote holds whose upstream later listed another integrity for it: kept as held,
-- each integrity recorded once.
CREATE TABLE package_version_divergence (
    repository_id      uuid        NOT NULL REFERENCES repository (id),
    package            text        NOT NULL,
    version            text        NOT NULL,
    upstream_integrity text        NOT NULL,
    recorded_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, package, version, upstream_integrity)
);

GRANT SELECT, INSERT ON package_version_divergence TO vauban_app;
