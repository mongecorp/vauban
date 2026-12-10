-- The artefacts list reads manifests newest push first, a page at a time.
CREATE INDEX manifest_pushed_at ON manifest (pushed_at DESC);
