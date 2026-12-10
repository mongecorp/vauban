-- Waivers now cover findings only under the authority that granted them: a new waiver-set
-- version, so no verdict judged under the earlier rule is served again.
INSERT INTO waiver_set (version) SELECT coalesce(max(version), 0) + 1 FROM waiver_set;
