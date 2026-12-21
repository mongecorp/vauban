-- A dist-tag's name is at most 128 characters, as the audit record keeps it. NOT VALID leaves any
-- name kept before unchecked and checks every name set from now on.
ALTER TABLE package_tag
    ADD CONSTRAINT package_tag_tag_length CHECK (char_length(tag) <= 128) NOT VALID;
