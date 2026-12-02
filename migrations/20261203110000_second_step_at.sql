-- VFR-21 (V-S), SAD §4.6.7: when a session completed its second step, for a fresh proof.
ALTER TABLE session ADD COLUMN second_step_at timestamptz;
