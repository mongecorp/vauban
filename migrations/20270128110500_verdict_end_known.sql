-- Whether the release that kept a verdict knew when time could change it. False for what an earlier
-- release kept, or still keeps beside this one: no end then says nothing.
ALTER TABLE verdict ADD COLUMN is_end_known boolean NOT NULL DEFAULT false;

GRANT UPDATE (is_end_known) ON verdict TO vauban_app;
