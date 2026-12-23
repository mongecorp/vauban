-- A person whose access has ended keeps their name, and can be given access again.
ALTER TABLE principal DROP CONSTRAINT principal_state_check;
ALTER TABLE principal ADD CONSTRAINT principal_state_check
    CHECK (state IN ('pre_activated', 'active', 'ended'));
