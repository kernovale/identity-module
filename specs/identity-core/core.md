# Core, Configuration and Integration (INF-001–004)
**Target:** V1.0. **Status:** baseline approved; interface details candidate.

- INF-001: library-first per product, separate deployment identifier, issuer and audience. Immutable application UUID v4 external account identifier. TypeScript direct caller and REST use same rules. No central user pool, organization core or shared SSO.
- INF-002: four packages; Core depends on interfaces only. Input and output separated from Prisma models. Host injects immutable typed config, clock, ID generator and security/persistence/provider ports. Startup rejects missing required provider/key/catalog or invalid policy. Runtime never reads process.env in Core.
- INF-003: explicit UoW, framework-agnostic results; primary PostgreSQL checks, fail closed. Expected business rejection may commit security counters or revocation; true transaction failure rolls back. No network/slow KDF inside transaction; revalidate state on entry. Client never receives uncommitted credentials.
- INF-004: separate runtime and migration roles, explicit start/stop/runOnce workers, no side effects on import, no auto migration, no triggers. Same policy/keyring across replicas, time via trusted UTC clock; transactional expiry/leases use a consistent verified time source.

Acceptance: clean independent consumer can compose runtime; static graph rejects unwanted imports; missing providers fail startup; default-deny route and direct service reject invalid caller; injected fakes enable deterministic unit tests; real DB concurrent rejection commits required audit/counters. Verify M0/M1 and every slice.
