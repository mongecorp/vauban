ALTER TABLE outbox
    ADD COLUMN attempts     integer     NOT NULL DEFAULT 0,
    ADD COLUMN available_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN parked_at    timestamptz,
    ADD COLUMN failure      text;

CREATE INDEX outbox_due ON outbox (available_at) WHERE parked_at IS NULL;
