import { connect, type DatabaseOptions } from "./client.js";
import { inTransaction, type Tx } from "./transaction.js";

/** Deleted rows per table. Record it, so that missed runs raise an alert. */
export interface CleanUpReport {
  readonly registrations: number;
  readonly proofs: number;
  readonly messages: number;
  readonly rateLimits: number;
  readonly securityEvents: number;
}

/**
 * The scheduled Host job, with the maintenance role. Nothing depends on it for security: expiry is checked at use.
 * Small batches in key order, so that it holds locks briefly and two runs cannot block each other for long.
 */
export async function cleanUp(options: DatabaseOptions, batch = 500): Promise<CleanUpReport> {
  if (!Number.isSafeInteger(batch) || batch < 1 || batch > 10_000) throw new RangeError("batch must be from 1 to 10000");
  const db = connect({ maxConnections: 1, ...options });
  const all = async (remove: (tx: Tx) => Promise<number>): Promise<number> => {
    for (let total = 0; ;) {
      const count = await inTransaction(db, remove);
      total += count;
      if (count === 0) return total;
    }
  };
  try {
    return {
      // No registration may stay pending longer than 24 hours. Claim, credential and proofs go with the account.
      registrations: await all((tx) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT account_id FROM identity.accounts WHERE activated_at IS NULL AND created_at < statement_timestamp() - interval '24 hours'
                                   ORDER BY account_id LIMIT ${batch})
        DELETE FROM identity.accounts a USING old WHERE a.account_id = old.account_id AND a.activated_at IS NULL`),
      proofs: await all((tx) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT token_id FROM identity.security_action_tokens WHERE expires_at < statement_timestamp() - interval '24 hours' ORDER BY token_id LIMIT ${batch})
        DELETE FROM identity.security_action_tokens t USING old WHERE t.token_id = old.token_id`),
      messages: await all((tx) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT message_id FROM identity.outbox_messages
                                   WHERE status IN ('DELIVERED', 'FAILED', 'EXPIRED', 'CANCELLED') AND completed_at < statement_timestamp() - interval '7 days'
                                   ORDER BY message_id LIMIT ${batch})
        DELETE FROM identity.outbox_messages m USING old WHERE m.message_id = old.message_id`),
      rateLimits: await all((tx) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT scope, identifier_digest, window_start FROM identity.rate_limit_buckets WHERE window_end < statement_timestamp()
                                   ORDER BY scope, identifier_digest, window_start LIMIT ${batch})
        DELETE FROM identity.rate_limit_buckets b USING old
         WHERE b.scope = old.scope AND b.identifier_digest = old.identifier_digest AND b.window_start = old.window_start`)
        // The time is checked again: an attempt can arrive while the row is being chosen.
        + await all((tx) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT scope, identifier_digest FROM identity.rate_limit_attempts WHERE expires_at < statement_timestamp()
                                   ORDER BY scope, identifier_digest LIMIT ${batch})
        DELETE FROM identity.rate_limit_attempts a USING old
         WHERE a.scope = old.scope AND a.identifier_digest = old.identifier_digest AND a.expires_at < statement_timestamp()`),
      securityEvents: await all((tx) => tx.$executeRaw`
        WITH old AS MATERIALIZED (SELECT event_id FROM identity.security_events WHERE occurred_at < statement_timestamp() - interval '90 days' ORDER BY event_id LIMIT ${batch})
        DELETE FROM identity.security_events e USING old WHERE e.event_id = old.event_id`),
    };
  } finally {
    await db.$disconnect();
  }
}
