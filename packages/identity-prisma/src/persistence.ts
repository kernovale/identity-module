import type { ConfigurationProblem, OperationalEvent, OutboxQueue, RateLimits, RefusalCounts, SessionAccess, StartupCheck, UnitOfWork } from "@kernovale/identity-core";
import { connect, type DatabaseOptions } from "./client.js";
import type { PrismaClient } from "./generated/client.js";
import { createOutboxQueue } from "./outbox.js";
import { createRateLimits } from "./rate-limits.js";
import { createRefusalCounts } from "./refusal-counts.js";
import { createSessionAccess } from "./session-access.js";
import { createStores } from "./stores.js";
import { inTransaction } from "./transaction.js";

export interface IdentityPersistence {
  readonly unitOfWork: UnitOfWork;
  readonly rateLimits: RateLimits;
  readonly sessionAccess: SessionAccess;
  readonly refusals: RefusalCounts;
  /** For the delivery worker. */
  readonly outbox: OutboxQueue;
  /** Belongs into `checks` of the ports. */
  readonly check: StartupCheck;
  /** Writes the last counts of refusals and ends the connections. Call it after the last request. */
  close(): Promise<void>;
}

export interface PersistenceOptions extends DatabaseOptions {
  /** The same as for Core. Gets REFUSALS_NOT_WRITTEN. */
  readonly observe?: (event: OperationalEvent) => void;
}

/** Uses the runtime role. Never migrates: `identity-migrate` does that before the start. */
export function createPersistence(options: PersistenceOptions): IdentityPersistence {
  const db = connect(options);
  const refusals = createRefusalCounts(db, () => {
    try { options.observe?.({ code: "REFUSALS_NOT_WRITTEN" }); } catch { /* A broken logger must not stop the counts. */ }
  });
  return {
    unitOfWork: { run: (work) => inTransaction(db, (tx) => work(createStores(tx))) },
    rateLimits: createRateLimits(db),
    sessionAccess: createSessionAccess(db),
    refusals,
    outbox: createOutboxQueue(db),
    check: { check: () => checkDatabase(db) },
    async close() {
      await refusals.close();
      await db.$disconnect();
    },
  };
}

/**
 * NOT_READY: not migrated to this version, or the grants are missing. INVALID: the role may do more than the runtime role, or can give itself more.
 * Nobody would notice that otherwise, and the rule that runtime cannot change roles depends on it.
 */
async function checkDatabase(db: PrismaClient): Promise<readonly ConfigurationProblem[]> {
  const [row] = await inTransaction(db, (tx) => tx.$queryRaw<{ ready: boolean; excessive: boolean }[]>`
    SELECT count(*) FILTER (WHERE c.relname IN ('outbox_messages', 'sessions') AND has_schema_privilege(n.oid, 'USAGE') AND has_table_privilege(c.oid, 'INSERT')) = 2 AS ready,
           coalesce(bool_or(pg_has_role(c.relowner, 'MEMBER') OR (c.relname IN ('accounts', 'security_events', 'sessions', 'refresh_tokens', 'authentication_lockouts') AND has_table_privilege(c.oid, 'DELETE'))
             OR (c.relname IN ('roles', 'role_permissions') AND has_any_column_privilege(c.oid, 'INSERT, UPDATE'))), false) AS excessive
      FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'identity' AND c.relkind = 'r'`);
  return [
    ...(row?.ready ? [] : [{ path: "database", reason: "NOT_READY" } as const]),
    ...(row?.excessive ? [{ path: "database.role", reason: "INVALID" } as const] : []),
  ];
}
