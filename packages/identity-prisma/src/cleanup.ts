import { IdentityUnavailableError } from "@kernovale/identity-core";
import { connect, type DatabaseOptions } from "./client.js";
import { inTransaction, type Tx } from "./transaction.js";

/** Deleted rows per table. Record it, so that missed runs raise an alert. */
export interface CleanUpReport {
  readonly registrations: number;
  readonly proofs: number;
  readonly messages: number;
  readonly rateLimits: number;
  readonly securityEvents: number;
  /** With their refresh tokens, which are needed until then to recognise a reuse. */
  readonly sessions: number;
  readonly familiarDevices: number;
  readonly refusalCounts: number;
}

/**
 * The scheduled Host job, with the maintenance role. Nothing depends on it for security: expiry is checked at use.
 * Small batches in key order, so that it holds locks briefly and two runs cannot block each other for long.
 * A batch that takes too long is halved. When one table fails, the others are still cleaned, and the first error is thrown at the end.
 */
export async function cleanUp(options: DatabaseOptions, batch = 500): Promise<CleanUpReport> {
  if (!Number.isSafeInteger(batch) || batch < 1 || batch > 10_000) throw new RangeError("batch must be from 1 to 10000");
  const db = connect({ maxConnections: 1, ...options });
  const failures: unknown[] = [];
  const limited = (work: (tx: Tx) => Promise<number>) => inTransaction(db, async (tx) => {
    // PostgreSQL itself stops the statement, before the connection gives up. Otherwise it would go on and block the smaller batch.
    await tx.$queryRaw`SELECT set_config('statement_timeout', '4000', true)`;
    return work(tx);
  });
  const all = async (remove: (tx: Tx, size: number) => Promise<number>): Promise<number> => {
    for (let [total, size] = [0, batch]; ;) {
      try {
        const count = await limited((tx) => remove(tx, size));
        total += count;
        if (count === 0) return total;
      } catch (error) {
        const reason = error instanceof IdentityUnavailableError ? error.reason : undefined;
        // Ends the whole run when the database is away. Otherwise only this statement was too slow, and the next run would fail at the same rows.
        if (reason === "DATABASE_UNAVAILABLE") await inTransaction(db, (tx) => tx.$queryRaw`SELECT 1`);
        // A smaller batch does not help against somebody else's lock. The next run does.
        if (reason !== "DATABASE_UNAVAILABLE" || size === 1) {
          failures.push(error);
          return total;
        }
        size = Math.floor(size / 2);
      }
    }
  };
  try {
    const report = {
      // No registration may stay pending longer than 24 hours. Claim, credential and proofs go with the account.
      registrations: await all((tx, size) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT account_id FROM identity.accounts WHERE activated_at IS NULL AND created_at < statement_timestamp() - interval '24 hours'
                                   ORDER BY account_id LIMIT ${size})
        DELETE FROM identity.accounts a USING old WHERE a.account_id = old.account_id AND a.activated_at IS NULL`),
      proofs: await all((tx, size) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT token_id FROM identity.security_action_tokens WHERE expires_at < statement_timestamp() - interval '24 hours' ORDER BY token_id LIMIT ${size})
        DELETE FROM identity.security_action_tokens t USING old WHERE t.token_id = old.token_id`),
      messages: await all((tx, size) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT message_id FROM identity.outbox_messages
                                   WHERE status IN ('DELIVERED', 'FAILED', 'EXPIRED', 'CANCELLED') AND completed_at < statement_timestamp() - interval '7 days'
                                   ORDER BY message_id LIMIT ${size})
        DELETE FROM identity.outbox_messages m USING old WHERE m.message_id = old.message_id`),
      // By position, because this role may not read the digests.
      rateLimits: await all((tx, size) => tx.$executeRaw`
        DELETE FROM identity.rate_limit_buckets WHERE window_end < statement_timestamp()
           AND ctid = ANY (ARRAY(SELECT ctid FROM identity.rate_limit_buckets WHERE window_end < statement_timestamp() ORDER BY ctid LIMIT ${size}))`)
        // The time is checked again: an attempt can arrive while the row is being chosen.
        + await all((tx, size) => tx.$executeRaw`
        DELETE FROM identity.rate_limit_attempts WHERE expires_at < statement_timestamp()
           AND ctid = ANY (ARRAY(SELECT ctid FROM identity.rate_limit_attempts WHERE expires_at < statement_timestamp() ORDER BY ctid LIMIT ${size}))`),
      securityEvents: await all((tx, size) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT event_id FROM identity.security_events WHERE occurred_at < statement_timestamp() - interval '90 days' ORDER BY event_id LIMIT ${size})
        DELETE FROM identity.security_events e USING old WHERE e.event_id = old.event_id`),
      // Nothing revives a session that has ended.
      sessions: await all((tx, size) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT session_id FROM identity.sessions WHERE idle_expires_at < statement_timestamp() - interval '30 days' ORDER BY session_id LIMIT ${size})
        DELETE FROM identity.sessions s USING old WHERE s.session_id = old.session_id`),
      // The expiry is checked again, because a login can renew a device while this waits for it.
      familiarDevices: await all((tx, size) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT device_id FROM identity.familiar_devices WHERE expires_at < statement_timestamp() ORDER BY device_id LIMIT ${size})
        DELETE FROM identity.familiar_devices d USING old WHERE d.device_id = old.device_id AND d.expires_at < statement_timestamp()`),
      refusalCounts: await all((tx, size) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT event_type, scope, minute FROM identity.rejection_counts WHERE minute < statement_timestamp() - interval '90 days' ORDER BY event_type, scope, minute LIMIT ${size})
        DELETE FROM identity.rejection_counts c USING old WHERE (c.event_type, c.scope, c.minute) = (old.event_type, old.scope, old.minute)`),
    };
    if (failures.length > 0) throw failures[0];
    return report;
  } finally {
    await db.$disconnect();
  }
}
