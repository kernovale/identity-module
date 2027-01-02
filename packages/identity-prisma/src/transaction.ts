import { IdentityUnavailableError } from "@kernovale/identity-core";
import { setTimeout as sleep } from "node:timers/promises";
import { classify, sanitized } from "./errors.js";
import type { Prisma, PrismaClient } from "./generated/client.js";

export type Tx = Prisma.TransactionClient;
const ROUNDS = 3;

const unavailable = (reason: "CONTENTION" | "OUTCOME_UNKNOWN" | "DATABASE_UNAVAILABLE", error: unknown) => new IdentityUnavailableError(reason, { cause: sanitized(error) });

/** One statement that only reads. It needs no transaction around it, which saves two round trips. */
export async function readOnce<T>(db: PrismaClient, read: (db: Pick<PrismaClient, "$queryRaw">) => Promise<T>): Promise<T> {
  try {
    return await read(db);
  } catch (error) {
    const failure = classify(error);
    if (failure === "FOREIGN") throw error;
    throw failure === "DATABASE" ? sanitized(error) : unavailable(failure === "RETRY" ? "CONTENTION" : "DATABASE_UNAVAILABLE", error);
  }
}

/**
 * The only place that opens transactions, which a lint rule checks.
 *
 * Always read committed, whatever the database defaults to: an older snapshot would hide what changed
 * while the transaction waited for a lock. `work` runs again after a deadlock or lock timeout.
 */
export async function inTransaction<T>(db: PrismaClient, work: (tx: Tx) => Promise<T>): Promise<T> {
  for (let round = 1; ; round++) {
    const state = { finished: false };
    try {
      return await db.$transaction(async (tx) => {
        const result = await work(tx);
        state.finished = true;
        return result;
      }, { isolationLevel: "ReadCommitted", maxWait: 3000, timeout: 10_000 });
    } catch (error) {
      const failure = classify(error);
      if (failure === "RETRY") {
        if (round === ROUNDS) throw unavailable("CONTENTION", error);
        await sleep(round * (10 + Math.random() * 40));
        continue;
      }
      // Only COMMIT was left, and its answer is missing. It may have worked, so nobody may repeat it blindly.
      if (state.finished) throw unavailable("OUTCOME_UNKNOWN", error);
      if (failure === "UNAVAILABLE") throw unavailable("DATABASE_UNAVAILABLE", error);
      throw failure === "DATABASE" ? sanitized(error) : error;
    }
  }
}
