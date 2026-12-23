-- The keys a trust kept before a declaration kept the public key alone are rewritten into that
-- form: what a version keeps of its keys changes, never which version it is or whom it names.
GRANT UPDATE (keys) ON trust_policy TO vauban_app;
