-- The walk that judges every released artefact again once the findings are rebuilt: one for the
-- install, a newer rebuild's replacing it, and how far it has judged.
CREATE TABLE released_judging_walk (
    is_the_walk             boolean PRIMARY KEY DEFAULT true CHECK (is_the_walk),
    walk                    bigint  NOT NULL,
    judged_up_to_repository text    NULL,
    judged_up_to_digest     text    NULL
);

INSERT INTO released_judging_walk (walk) VALUES (0);

GRANT SELECT, UPDATE ON released_judging_walk TO vauban_app;
