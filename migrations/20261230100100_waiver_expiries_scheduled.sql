-- Each waiver in force is taken out by `work` when its expiry comes, as one granted from now on is.
INSERT INTO outbox (id, topic, payload, available_at)
SELECT gen_random_uuid(), 'waiver.expiry_reached', jsonb_build_object('waiver', id), expires_at
  FROM waiver
 WHERE revoked_at IS NULL AND lapsed_at IS NULL;
