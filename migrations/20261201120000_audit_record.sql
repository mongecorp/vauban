-- VFR-23: the audit record, in the Foundation FR-23 shape, append-only by grant.
CREATE TABLE audit_record (
    id                 uuid        NOT NULL,
    recorded_at        timestamptz NOT NULL DEFAULT now(),
    module             text        NOT NULL,
    actor              uuid        NOT NULL,
    authority          uuid        NOT NULL,
    delegation         uuid[]      NOT NULL DEFAULT '{}',
    action             text        NOT NULL
        CHECK (action IN ('read', 'write', 'promote', 'administer', 'waive', 'set_policy')),
    repository         uuid        NOT NULL,
    code               text        NOT NULL CHECK (code ~ '^[a-z_]+$'),
    artefact           text,
    outcome            text        NOT NULL CHECK (outcome IN ('permitted', 'denied')),
    decision_reference text,
    PRIMARY KEY (id, recorded_at)
) PARTITION BY RANGE (recorded_at);

-- One partition a month, so that retention is a DROP and never a DELETE.
CREATE FUNCTION audit_prepare_partitions(months_ahead integer) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    first_month date := date_trunc('month', now())::date;
    month       date;
BEGIN
    FOR offset_months IN 0..months_ahead LOOP
        month := (first_month + make_interval(months => offset_months))::date;
        EXECUTE format(
            'CREATE TABLE IF NOT EXISTS %I PARTITION OF audit_record FOR VALUES FROM (%L) TO (%L)',
            'audit_record_' || to_char(month, 'YYYY_MM'),
            month,
            (month + interval '1 month')::date
        );
    END LOOP;
END $$;

CREATE FUNCTION audit_drop_partitions_older_than(months integer) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE
    cutoff    date := (date_trunc('month', now()) - make_interval(months => months))::date;
    partition text;
    dropped   integer := 0;
BEGIN
    FOR partition IN
        SELECT child.relname FROM pg_inherits
        JOIN pg_class child ON child.oid = pg_inherits.inhrelid
        JOIN pg_class parent ON parent.oid = pg_inherits.inhparent
        WHERE parent.relname = 'audit_record'
          AND child.relname ~ '^audit_record_[0-9]{4}_[0-9]{2}$'
          AND to_date(substring(child.relname from 14), 'YYYY_MM') + interval '1 month' <= cutoff
    LOOP
        EXECUTE format('DROP TABLE %I', partition);
        dropped := dropped + 1;
    END LOOP;
    RETURN dropped;
END $$;

REVOKE ALL ON FUNCTION audit_prepare_partitions(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_drop_partitions_older_than(integer) FROM PUBLIC;

SELECT audit_prepare_partitions(2);

GRANT USAGE ON SCHEMA vauban TO vauban_audit_writer;
GRANT SELECT, INSERT ON audit_record TO vauban_audit_writer;
