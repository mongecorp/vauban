-- When a repository's manifest was last pulled, written from each serve pod's batch at most
-- once an hour; what a pod held when it crashed is lost, which a 7-day window tolerates.
ALTER TABLE manifest ADD COLUMN last_pulled_at timestamptz;
