ALTER TABLE artefact           ADD PRIMARY KEY (id);
ALTER TABLE component          ADD PRIMARY KEY (id);
ALTER TABLE advisory           ADD PRIMARY KEY (id);
CREATE UNIQUE INDEX component_identity      ON component (ecosystem, name, version);
CREATE INDEX advisory_range_package         ON advisory_range (ecosystem, name);
CREATE INDEX advisory_range_advisory        ON advisory_range (advisory_id);
ALTER TABLE artefact_component ADD PRIMARY KEY (artefact_id, component_id, path);
-- Covering, so a reverse lookup is an index-only scan: SAD §10.3 ladder step 1, taken by the spike.
CREATE INDEX artefact_component_reverse     ON artefact_component (component_id) INCLUDE (artefact_id, path);
ALTER TABLE verdict ADD PRIMARY KEY (artefact_id, artefact_facts_version,
                                     policy_version, advisory_set_version, waiver_set_version);
