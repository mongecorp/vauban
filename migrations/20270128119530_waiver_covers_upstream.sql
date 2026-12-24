-- Whether a waiver also covers the records that come from its advisory alone. Those granted before,
-- and those a release before this one grants, cover the records they name and no other.
ALTER TABLE waiver ADD COLUMN covers_upstream boolean NOT NULL DEFAULT false;
