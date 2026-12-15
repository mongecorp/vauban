-- Whether a repository's declaration says it enforces policy; NULL leaves it to the screen.
ALTER TABLE repository ADD COLUMN declared_enforcement boolean NULL;
