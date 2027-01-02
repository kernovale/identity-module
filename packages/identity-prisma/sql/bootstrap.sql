-- Run once by a database administrator, before the first identity migration.
-- psql variables: migrator, runtime, maintenance (existing LOGIN roles).
CREATE SCHEMA identity AUTHORIZATION :"migrator";
REVOKE ALL ON SCHEMA identity FROM PUBLIC;
GRANT USAGE ON SCHEMA identity TO :"runtime", :"maintenance";
