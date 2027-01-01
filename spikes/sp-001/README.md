# SP-001 spike: runtime and package compatibility

**Experimental. Not production code.** Report: [SP-001](../../docs/technical-spikes/SP-001.md).

This is a separate pnpm workspace with its own lockfile, so no spike dependency
reaches the real packages. Fixtures extend the real `tsconfig.base.json`.

| Path | Purpose | Kind |
|---|---|---|
| `packages/` | Minimal mirrors of the four packages, using real NestJS and Prisma | Experimental |
| `tests/` | Vitest checks for injection, HTTP and the Prisma client | Experimental |
| `consumer/` | Host installed outside the repository from packed tarballs | Reusable test |
| `dependency-cruiser.config.mjs` | Boundary rules, also run on the real packages | Reusable rule set |
| `boundary-violations/` | Each file breaks the rule in its name | Reusable test |
| `scripts/` | `verify.mjs` runs everything; `verify-clean.sh` runs it on a clean copy | Reusable test |
| `evidence/` | Recorded results per platform | Evidence |

Run all checks from any directory in the repository:

```sh
spikes/sp-001/scripts/verify-clean.sh
```
