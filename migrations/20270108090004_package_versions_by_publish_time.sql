-- The artefacts list reads package versions newest publication first, a page at a time.
CREATE INDEX package_version_published_at ON package_version (published_at DESC);
