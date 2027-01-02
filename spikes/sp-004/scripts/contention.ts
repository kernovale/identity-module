// How long does the slowest database decision take when many logins for one account wait for its lock? Two pools, no hashing, so this is worse than real.
// 80 connections at most, because PostgreSQL allows 100 by default.
import { createM3Database } from "../../sp-003/support/m3-db.ts";
import { decideLogin, readEvidence } from "../../sp-003/src/m3.ts";
import { addAccounts, emailOf } from "../src/accounts.ts";
const db = await createM3Database();
try {
  await addAccounts(db.admin, 400, "$argon2id$x");
  const pools = [db.runtime({ max: 40 }), db.runtime({ max: 40 })];
  const { rows } = await db.admin.query("SELECT account_id FROM identity.account_email_claims WHERE normalized_email LIKE 'ACTIVE%' ORDER BY normalized_email");
  await Promise.all(pools.flatMap((pool) => Array.from({ length: 40 }, () => pool.query("SELECT pg_sleep(0.05)")))); // connections are open
  const out: Record<string, unknown>[] = [];
  for (const parallel of [2, 9, 18, 40, 80]) {
    const slowest = { same: [] as number[], different: [] as number[] };
    for (let round = 0; round < 15; round++) for (const which of ["same", "different"] as const) {
      const evidence = await Promise.all(Array.from({ length: parallel }, (_, i) => readEvidence(pools[i % 2]!, rows[which === "same" ? round : 100 + i].account_id, false)));
      const times = await Promise.all(evidence.map(async (e, i) => { const started = performance.now(); await decideLogin({ pool: pools[i % 2]! }, e); return performance.now() - started; }));
      slowest[which].push(Math.max(...times));
    }
    const median = (x: number[]) => x.sort((p, q) => p - q)[7]!.toFixed(1);
    out.push({ parallel, "one account, slowest ms (median)": median(slowest.same), "worst": Math.max(...slowest.same).toFixed(1), "different accounts": median(slowest.different) });
  }
  console.table(out);
  console.log(JSON.stringify({ node: process.version, platform: `${process.platform}-${process.arch}`, rows: out }));
} finally { await db.close(); }
