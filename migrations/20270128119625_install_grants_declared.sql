-- Whether the access declaration gave the grant, so that it takes it back once it no longer does.
ALTER TABLE permission_grant
    ADD COLUMN is_taken_back_when_undeclared boolean NOT NULL DEFAULT false;

GRANT UPDATE (is_taken_back_when_undeclared) ON permission_grant TO vauban_app;
