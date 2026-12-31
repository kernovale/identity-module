-- Test-only second version: add a required column to populated tables.
BEGIN;

ALTER TABLE identity.accounts ADD COLUMN locale text;
UPDATE identity.accounts SET locale = 'und';
ALTER TABLE identity.accounts ALTER COLUMN locale SET NOT NULL;
ALTER TABLE identity.accounts ADD CONSTRAINT accounts_locale_check CHECK (locale <> '');

COMMIT;
