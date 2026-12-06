-- VADR-013: each subscriber of a topic takes its own delivery of an event, with its own attempts,
-- lease and parking. The event leaves the outbox once every subscriber has it. The outbox's own
-- attempt columns stay for workers of the previous release.
CREATE TABLE outbox_delivery (
    event_id     uuid        NOT NULL REFERENCES outbox (id) ON DELETE CASCADE,
    subscriber   text        NOT NULL,
    topic        text        NOT NULL,
    attempts     integer     NOT NULL DEFAULT 0,
    available_at timestamptz NOT NULL DEFAULT now(),
    parked_at    timestamptz,
    failure      text,
    delivered_at timestamptz,
    PRIMARY KEY (event_id, subscriber)
);

CREATE INDEX outbox_delivery_due ON outbox_delivery (available_at)
    WHERE delivered_at IS NULL AND parked_at IS NULL;

GRANT SELECT, INSERT, UPDATE, DELETE ON outbox_delivery TO vauban_app;
