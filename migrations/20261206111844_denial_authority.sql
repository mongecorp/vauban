-- D-41: who may read a denial is whoever may read the repository it was made in, so the denial
-- keeps that repository's authority. A denial kept before this is NULL, for administrators only.
ALTER TABLE denial ADD COLUMN authority uuid NULL;
