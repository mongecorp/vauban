-- SAD §4.6.7: a session begun with a recovery code invites its principal to enrol again.
ALTER TABLE session ADD COLUMN began_with_recovery_code boolean NOT NULL DEFAULT false;
