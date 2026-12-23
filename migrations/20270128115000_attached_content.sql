-- What a manifest presenting itself as signatures or attestations holds, read once: the image
-- they are all about, or NULL when it holds anything else or could not be read whole.
CREATE TABLE attached_content (
    manifest_digest text PRIMARY KEY,
    attached_to     text
);

GRANT SELECT, INSERT ON attached_content TO vauban_app;

-- Read again what is attached to images, so what is held already is read for what it holds.
DELETE FROM attached_reading;
