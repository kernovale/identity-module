-- Test-only: the first statement works, the second fails.
BEGIN;

CREATE TABLE identity.half_applied (id uuid PRIMARY KEY);
ALTER TABLE identity.table_that_does_not_exist ADD COLUMN x text;

COMMIT;
