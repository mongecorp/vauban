-- SAD §4.6.7: a principal may name each of its second factors; one left unnamed has none.
ALTER TABLE totp_factor ADD COLUMN name text;
ALTER TABLE passkey ADD COLUMN name text;
