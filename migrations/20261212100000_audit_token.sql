-- An action taken through a Vauban token names it, so the record still resolves once the
-- token is revoked; `delegation` stays for delegation.
ALTER TABLE audit_record ADD COLUMN token uuid NULL;
