-- A signature refused because a trusted root did not know its log or its authority is checked again
-- under another: what it comes to is replaced, never which signature it is or what it is over.
GRANT UPDATE (trusted_root, identity, issuer, log_id, integrated_at, refusal, detail)
    ON signature_fact TO vauban_app;
