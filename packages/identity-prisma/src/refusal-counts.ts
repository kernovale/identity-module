import type { RefusalCounts } from "@kernovale/identity-core";
import type { PrismaClient } from "./generated/client.js";
import { inTransaction } from "./transaction.js";

const MINUTE = 60_000;
/** At most one write in this time, however many requests are refused. */
const INTERVAL = 1000;

export interface RefusalWriter extends RefusalCounts {
  /** Writes what is left. Later refusals are ignored. Never throws. */
  close(): Promise<void>;
}

/**
 * SEC-005, decision A9: one number for each type, scope and minute in memory. A crash loses up to a second of them.
 * While the database is away they stay here and are written when it returns. The minute is that of this server, which is good enough for a count.
 */
export function createRefusalCounts(db: PrismaClient, failed: () => void): RefusalWriter {
  let waiting = new Map<string, number>();
  let timer: NodeJS.Timeout | undefined;
  let writing: Promise<void> = Promise.resolve();
  let failing = false;
  let closed = false;

  const write = async () => {
    if (waiting.size === 0) return;
    const batch = waiting;
    waiting = new Map();
    // In one order, so that two processes cannot block each other.
    const rows = [...batch].sort(([a], [b]) => (a < b ? -1 : 1)).map(([key, count]) => { const [type = "", scope = "", minute = ""] = key.split(" "); return { type, scope, minute, count }; });
    try {
      await inTransaction(db, (tx) => tx.$executeRaw`
        INSERT INTO identity.rejection_counts AS c (event_type, scope, minute, count)
        SELECT * FROM unnest(${rows.map((row) => row.type)}::text[], ${rows.map((row) => row.scope)}::text[], ${rows.map((row) => row.minute)}::timestamptz[], ${rows.map((row) => row.count)}::bigint[])
        ON CONFLICT (event_type, scope, minute) DO UPDATE SET count = c.count + excluded.count`);
      failing = false;
    } catch {
      // After a lost answer to COMMIT they can be counted twice. Better than not at all.
      for (const [key, count] of batch) waiting.set(key, (waiting.get(key) ?? 0) + count);
      // After `close` they are lost, so it is said again.
      if (!failing || closed) failed();
      failing = true;
    }
  };
  // One after the other, so that `close` also waits for a write that is under way.
  const flush = () => (writing = writing.then(write));
  const schedule = () => {
    // Must not keep a process alive. `close` of the persistence writes the rest.
    timer ??= setTimeout(() => {
      void flush().then(() => { timer = undefined; if (waiting.size > 0 && !closed) schedule(); });
    }, INTERVAL).unref();
  };
  return {
    add(type, scope) {
      if (closed) return;
      const key = `${type} ${scope} ${new Date(Math.floor(Date.now() / MINUTE) * MINUTE).toISOString()}`;
      waiting.set(key, (waiting.get(key) ?? 0) + 1);
      schedule();
    },
    close() {
      closed = true;
      clearTimeout(timer);
      return flush();
    },
  };
}
