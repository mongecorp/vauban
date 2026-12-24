-- What the declaration last applied grants to a name no account in use holds, given once one does.
CREATE TABLE awaited_grant (
    principal_name text NOT NULL,
    action         text NOT NULL
        CHECK (action IN ('read', 'write', 'promote', 'administer', 'waive', 'set_policy')),
    repository     uuid NOT NULL,
    PRIMARY KEY (principal_name, repository, action)
);

CREATE INDEX awaited_grant_repository ON awaited_grant (repository);
CREATE INDEX permission_grant_repository ON permission_grant (repository);

GRANT SELECT, INSERT, DELETE ON awaited_grant TO vauban_app;
