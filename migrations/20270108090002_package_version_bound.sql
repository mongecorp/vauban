-- A version is at most 256 characters, as npm's semver reads it and the audit record keeps it.
-- NOT VALID leaves any version kept before unchecked and checks every version kept from now on.
ALTER TABLE package_version
    ADD CONSTRAINT package_version_version_length CHECK (char_length(version) <= 256) NOT VALID;
