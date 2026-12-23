-- A verdict past its validity gives way to the one judged next under the same key.
GRANT UPDATE (advisory_set_version, state, denial_ref, reason, valid_until) ON verdict TO vauban_app;
