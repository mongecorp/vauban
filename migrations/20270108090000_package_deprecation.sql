-- A version deprecated keeps the message npm prints when it is installed; none while it is not.
ALTER TABLE package_version
    ADD COLUMN deprecated text NULL CHECK (char_length(deprecated) <= 1024);
