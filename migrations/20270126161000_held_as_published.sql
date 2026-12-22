-- When `maintain` published the package a version is held as; NULL until it has, whichever
-- release of `serve` held it.
ALTER TABLE package_version ADD COLUMN held_as_published_at timestamptz;
