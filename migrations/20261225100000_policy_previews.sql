-- Previews of draft policies while work judges them a page at a time: what each page counted, and
-- the last holding it judged. Starting a preview supersedes any other still being judged.
CREATE TABLE policy_preview (
    id                    uuid        PRIMARY KEY,
    draft                 text        NOT NULL,
    author                text        NOT NULL,
    started_at            timestamptz NOT NULL,
    advisory_set          bigint      NOT NULL,
    after_repository      text,
    after_digest          text,
    judged                bigint      NOT NULL DEFAULT 0,
    refused               bigint      NOT NULL DEFAULT 0,
    refused_by_rule       jsonb       NOT NULL DEFAULT '{}',
    refused_by_repository jsonb       NOT NULL DEFAULT '{}',
    served_unevaluated    bigint      NOT NULL DEFAULT 0,
    pulled_recently       bigint               DEFAULT 0,
    released              bigint      NOT NULL DEFAULT 0,
    neither               bigint      NOT NULL DEFAULT 0,
    is_complete           boolean     NOT NULL DEFAULT false,
    is_superseded         boolean     NOT NULL DEFAULT false,
    CHECK ((after_repository IS NULL) = (after_digest IS NULL))
);

CREATE INDEX policy_preview_being_judged ON policy_preview (id)
    WHERE NOT is_complete AND NOT is_superseded;

GRANT SELECT, INSERT, UPDATE, DELETE ON policy_preview TO vauban_app;
