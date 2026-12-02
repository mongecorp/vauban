-- VFR-21 (V-S), SAD §4.6.7: a second factor is required of every local principal while this one
-- row exists, and left to each otherwise.
CREATE TABLE second_factor_policy (
    id smallint PRIMARY KEY CHECK (id = 1)
);

GRANT SELECT, INSERT, DELETE ON second_factor_policy TO vauban_app;
