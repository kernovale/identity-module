# identity-prisma
PostgreSQL 18 persistence for the Identity Module: migrations, rights, transactions, rate limits, cleanup. `identity-core` is a peer dependency: install the same version of all identity packages.

## Roles
| Role | Used by | May |
|---|---|---|
| migrator | Deployment pipeline | Own the schema, run `identity-migrate` and `deployRoles` |
| runtime | API and worker | Read and write what registration and login need. No roles, no permissions, no deletes of accounts, events, sessions or failure counters |
| maintenance | Scheduled `cleanUp` job | Delete expired rows. Cannot read addresses, hashes, digests or payloads |

The Host creates the three login roles. An administrator then runs [`sql/bootstrap.sql`](sql/bootstrap.sql) once.

## Deployment
Never at application start, in this order:

1. `identity-migrate` applies the migrations, then the rights in [`sql/grants.sql`](sql/grants.sql). It reads `IDENTITY_MIGRATION_URL`, `IDENTITY_RUNTIME_ROLE`, `IDENTITY_MAINTENANCE_ROLE` and `PRISMA_SCHEMA_ENGINE_BINARY`. `prisma version` downloads the engine and prints its path; an engine with an unknown hash is refused. Install `prisma` 7.10.1 in the pipeline with the overrides from this repository's `pnpm-workspace.yaml`.
2. `deployRoles` creates product roles and permissions. A default role never gets an `identity.*` permission and keeps its mark while accounts hold it. Before you remove the mark, make sure no replica uses the role any more. A replica that still does answers every activation with 503, so that nobody gets the unmarked role.
3. Start the API. `createPersistence` gives Core its `unitOfWork`, `rateLimits`, `sessionAccess`, `refusals` and a startup check. Pass it the same `observe` as Core: it reports `REFUSALS_NOT_WRITTEN` when counts of refused requests cannot be stored. The check refuses a database that is not migrated and a role with too many rights.

If a migration fails, Prisma prints only the follow-up error. The cause is in the PostgreSQL log. Nothing of the failed file stays behind, but Prisma refuses every further run until you confirm that:

```sh
DATABASE_URL="<migrator URL>?schema=identity" npx prisma migrate resolve --rolled-back <name of the migration> --config node_modules/@kernovale/identity-prisma/prisma.config.mjs
```

The migration of M3 locks `accounts`, then `outbox_messages`. It waits at most 5 seconds for each, and registrations and confirmations wait behind it meanwhile. The API gives up after a while, so some of them can end with 503. Run it at a quiet time, when no long transaction is open. An email confirmation, or a new registration after an expired one, uses the two tables in the other order, so PostgreSQL may end one of the two with `deadlock detected`. Neither case leaves anything half done: if it was the migration, confirm as above and run it again. Afterwards start the workers of the new version, then the API. Processes of the version before keep working on the new schema.

## Operation
- `sslmode` is required when the database is on another machine: `verify-full`, with `sslrootcert=<file>` for a private authority, or `disable` when you accept an unencrypted connection. Without encryption, `sslrootcert`, `sslcert` and `sslkey` are refused. Other modes are refused, because the Prisma engine and the driver read them differently. The same holds for `identity-migrate`, which accepts no other parameters.
- Every connection sets limits for idle transactions (5 s) and lock waits (3 s) through `options`. A connection pooler that drops `options` removes them, so it must pass them on or set the same values.
- Run `cleanUp` at least once a day and raise an alert when a run is missing. Security does not depend on it: expiry is checked at use.
- **Connect to the primary.** `sessionAccess` refuses a server that only reads, because a replica can lag behind a revocation.
- Refused requests are counted in `rejection_counts`, per minute and without addresses or accounts. The process writes them at most once a second and in `close`, so call `close` when it ends. A crash loses up to a second of them; while the database is away they wait in memory. After a lost answer they can be counted twice.
- `cleanUp` deletes a session with its refresh tokens 30 days after its idle deadline, expired devices at once, and counts after 90 days.
- Every connection uses UTC, whatever the server, database or role says. A pooler in between must pass on the `options` of a connection; we have tested none. Before you update from a build older than this rule on a database that did not use UTC: stop the API, let the worker empty the outbox, then update both together. Messages still waiting would end as `PAYLOAD_INVALID`.
- An answer that takes longer than 5 seconds counts as an outage, and its connection is closed. `cleanUp` stops a batch after 4 seconds and tries half of it. When one table still fails, or somebody holds a lock on it, it cleans the others and then throws, so record a failed run as well.
- Errors carry fixed codes and constraint names, never addresses or hashes.
- The PostgreSQL log is yours. Statements hold placeholders, but `log_statement`, `log_min_duration_statement` or `auto_explain` also log their values: addresses and password hashes. Set `log_parameter_max_length = 0` when you use one of them, and leave `log_parameter_max_length_on_error` at 0.
