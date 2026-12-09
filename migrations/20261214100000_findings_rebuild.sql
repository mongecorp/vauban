-- A rebuild of the finding projection, requested and then answered by `vauban maintain`, which
-- holds the DDL to build the new table beside the old and swap it in.
CREATE TABLE findings_rebuild (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    requested_at timestamptz NOT NULL DEFAULT now(),
    rebuilt_at   timestamptz NULL
);
