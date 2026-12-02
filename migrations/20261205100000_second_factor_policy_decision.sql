-- VFR-21 (V-S), SAD §4.6.7: the second-factor policy has been decided, by an administrator or by
-- the install-time setting, while this one row exists; until then that setting may require it.
-- Whether it is required stays the row in second_factor_policy, as the previous release reads it.
CREATE TABLE second_factor_policy_decision (
    id smallint PRIMARY KEY CHECK (id = 1)
);

-- A policy an administrator required through the previous release was decided then.
INSERT INTO second_factor_policy_decision (id) SELECT 1 WHERE EXISTS (SELECT 1 FROM second_factor_policy);

GRANT SELECT, INSERT ON second_factor_policy_decision TO vauban_app;
