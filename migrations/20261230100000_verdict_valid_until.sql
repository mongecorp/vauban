-- When the earliest of the waivers a verdict leaned on expires: past it, the verdict is not found.
ALTER TABLE verdict ADD COLUMN valid_until timestamptz;
