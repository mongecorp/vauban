-- How far `maintain` has read what was attached to images before Vauban read it on its push: when
-- the first pass began, which pass is under way, the last manifest it looked at, and whether that
-- pass is done.
CREATE TABLE attached_reading (
    is_the_only_row boolean     PRIMARY KEY DEFAULT true CHECK (is_the_only_row),
    began_at        timestamptz NOT NULL,
    is_second_pass  boolean     NOT NULL,
    repository_id   uuid,
    artefact_id     uuid,
    is_done         boolean     NOT NULL
);

GRANT SELECT, INSERT, UPDATE ON attached_reading TO vauban_app;
