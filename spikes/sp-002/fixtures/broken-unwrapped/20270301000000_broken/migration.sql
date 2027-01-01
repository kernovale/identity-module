-- Test-only: the same failure without BEGIN and COMMIT.
CREATE TABLE identity.half_applied (id uuid PRIMARY KEY);
ALTER TABLE identity.table_that_does_not_exist ADD COLUMN x text;
