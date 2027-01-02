import type { RateLimits } from "@kernovale/identity-core";
import type { PrismaClient } from "./generated/client.js";
import { bytes } from "./stores.js";
import { inTransaction, readOnce } from "./transaction.js";

const secondsUntil = (end: Date, now: Date): number => Math.max(1, Math.ceil((end.getTime() - now.getTime()) / 1000));

/** SEC-001. The row lock of ON CONFLICT puts simultaneous requests in order, also across replicas. */
export const createRateLimits = (db: PrismaClient): RateLimits => ({
  takeFixed: (scope, identifier, { limit, windowSeconds }) => inTransaction(db, async (tx) => {
    const rows = await tx.$queryRaw<{ now: Date; window_end: Date; allowed: boolean }[]>`
      WITH slot AS (
        SELECT to_timestamp(floor(extract(epoch FROM statement_timestamp()) / ${windowSeconds}::integer) * ${windowSeconds}::integer) AS start),
      taken AS (
        INSERT INTO identity.rate_limit_buckets AS b (scope, identifier_digest, window_start, window_end, count)
        SELECT ${scope}, ${bytes(identifier)}, start, start + ${windowSeconds}::integer * interval '1 second', 1 FROM slot
        ON CONFLICT (scope, identifier_digest, window_start) DO UPDATE SET count = b.count + 1 WHERE b.count < ${limit}::integer
        RETURNING 1)
      SELECT clock_timestamp() AS now, start + ${windowSeconds}::integer * interval '1 second' AS window_end, EXISTS (SELECT 1 FROM taken) AS allowed FROM slot`;
    const row = rows[0];
    if (!row) throw new Error("no rate limit decision");
    return { allowed: row.allowed, now: row.now, retryAfterSeconds: row.allowed ? 0 : secondsUntil(row.window_end, row.now) };
  }),

  peekFixed: async (scope, identifier, { limit }) => {
    const [row] = await readOnce(db, (on) => on.$queryRaw<{ now: Date; window_end: Date | null }[]>`
      SELECT clock_timestamp() AS now, (SELECT max(window_end) FROM identity.rate_limit_buckets
        WHERE scope = ${scope} AND identifier_digest = ${bytes(identifier)} AND window_end > statement_timestamp() AND count >= ${limit}::integer) AS window_end`);
    if (!row) throw new Error("no rate limit decision");
    return { allowed: row.window_end === null, now: row.now, retryAfterSeconds: row.window_end === null ? 0 : secondsUntil(row.window_end, row.now) };
  },

  takeSliding: (scope, identifier, { limit, windowSeconds, intervalSeconds }) => inTransaction(db, async (tx) => {
    const key = bytes(identifier);
    // clock_timestamp() after ON CONFLICT is read under the row lock, so entries are in order.
    const taken = await tx.$queryRaw<{ now: Date; entry: string }[]>`
      INSERT INTO identity.rate_limit_attempts AS a (scope, identifier_digest, attempted_at, expires_at)
      VALUES (${scope}, ${key}, ARRAY[clock_timestamp()], clock_timestamp() + greatest(${windowSeconds}::integer, ${intervalSeconds}::integer) * interval '1 second')
      ON CONFLICT (scope, identifier_digest) DO UPDATE
        SET attempted_at = ARRAY(SELECT t FROM unnest(a.attempted_at) AS t
                                  WHERE t > clock_timestamp() - greatest(${windowSeconds}::integer, ${intervalSeconds}::integer) * interval '1 second' ORDER BY t) || clock_timestamp(),
            expires_at = clock_timestamp() + greatest(${windowSeconds}::integer, ${intervalSeconds}::integer) * interval '1 second'
        WHERE (SELECT count(*) < ${limit}::integer FROM unnest(a.attempted_at) AS t WHERE t > clock_timestamp() - ${windowSeconds}::integer * interval '1 second')
          AND NOT EXISTS (SELECT 1 FROM unnest(a.attempted_at) AS t WHERE t > clock_timestamp() - ${intervalSeconds}::integer * interval '1 second')
      RETURNING a.attempted_at[cardinality(a.attempted_at)] AS now, (extract(epoch FROM a.attempted_at[cardinality(a.attempted_at)]) * 1000000)::bigint::text AS entry`;
    if (taken[0]) return { allowed: true, now: taken[0].now, retryAfterSeconds: 0, entry: taken[0].entry };
    // Refused, but the row is locked, so this reads what the decision saw.
    const rows = await tx.$queryRaw<{ now: Date; free_at: Date | null }[]>`
      SELECT clock_timestamp() AS now, greatest(
               (SELECT max(t) FROM unnest(a.attempted_at) AS t) + ${intervalSeconds}::integer * interval '1 second',
               (SELECT t FROM unnest(a.attempted_at) AS t ORDER BY t DESC OFFSET ${limit - 1}::integer LIMIT 1) + ${windowSeconds}::integer * interval '1 second') AS free_at
        FROM identity.rate_limit_attempts a WHERE a.scope = ${scope} AND a.identifier_digest = ${key}`;
    const row = rows[0];
    if (!row) throw new Error("no rate limit decision");
    return { allowed: false, now: row.now, retryAfterSeconds: secondsUntil(row.free_at ?? row.now, row.now), entry: "" };
  }),

  giveBackSliding: (scope, identifier, entry) => inTransaction(db, async (tx) => {
    // Cuts one element out by position: array_remove would take every entry of the same microsecond.
    await tx.$executeRaw`
      UPDATE identity.rate_limit_attempts a
         SET attempted_at = ARRAY(SELECT t FROM unnest(a.attempted_at) WITH ORDINALITY AS e (t, n)
               WHERE n <> (SELECT min(m) FROM unnest(a.attempted_at) WITH ORDINALITY AS f (u, m) WHERE (extract(epoch FROM u) * 1000000)::bigint = ${entry}::bigint) ORDER BY n)
       WHERE a.scope = ${scope} AND a.identifier_digest = ${bytes(identifier)}
         AND EXISTS (SELECT 1 FROM unnest(a.attempted_at) AS u WHERE (extract(epoch FROM u) * 1000000)::bigint = ${entry}::bigint)`;
  }),
});
