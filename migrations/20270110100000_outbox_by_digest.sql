-- Judging asks whether the matching of one artefact is still owed: found by the digest its event
-- names, however long the backlog.
CREATE INDEX outbox_digest ON outbox (topic, (payload ->> 'digest'));
