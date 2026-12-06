-- D-52: a denial keeps what it was judged on, since the verdict naming it is a cache, and the
-- severity and fix of its finding. A denial kept before this is NULL, and has no standing.
ALTER TABLE denial
    ADD COLUMN repository           text   NULL,
    ADD COLUMN artefact_digest      text   NULL,
    ADD COLUMN advisory_set_version bigint NULL,
    ADD COLUMN severity             text   NULL
        CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    ADD COLUMN fixed_version        text   NULL;
