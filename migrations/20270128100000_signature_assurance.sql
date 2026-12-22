-- What vouched that a signature's log entry was logged: an inclusion proof, or only the log's
-- signed promise, as cosign 2 keeps under its tag. A row an earlier release wrote, or writes during
-- a rollout, was vouched for by a proof.
ALTER TABLE signature_fact
    ADD COLUMN assurance text NOT NULL DEFAULT 'inclusion-proof'
        CHECK (assurance IN ('inclusion-proof', 'signed-promise'));
