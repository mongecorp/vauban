-- What each advisory reaches starts empty: every held artefact is refreshed, a page at a time.
INSERT INTO outbox (id, topic, payload)
VALUES (gen_random_uuid(), 'exposure.rebuild_requested', jsonb_build_object('after', NULL));
