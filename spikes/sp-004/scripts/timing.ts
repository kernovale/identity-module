// Does the time of a login or registration show what kind of account an address has? Real Argon2id, real PostgreSQL.
// Usage: SPIKE_ADMIN_URL=... node scripts/timing.ts [seconds per cell with fixed phases]. Run it alone on a quiet machine.
//
// `phase` compares only the database work with its pause, without the noise of queue and hash, so it shows a difference best.
// Separation is the chance that one value of this kind is larger than one of an unknown address. 0.5 tells nothing.
// `control` are more unknown addresses. What they show is noise.
import { setTimeout as sleep } from "node:timers/promises";
import { createM3Database } from "../../sp-003/support/m3-db.ts";
import { addAccounts, emailOf, KINDS as ACCOUNTS, type Kind as Account } from "../src/accounts.ts";
import { login, register, type Phases, type Replica } from "../src/flows.ts";
import { KdfGate } from "../src/kdf-gate.ts";
import { hashPassword, normalizeForLogin } from "../src/password.ts";

const SECONDS = Number(process.argv[2] ?? 8);
const KINDS = [...ACCOUNTS, "control"] as const;
type Kind = Account | "control";
const REAL = ["pending", "active", "suspended", "locked"] as const;
const wrong = normalizeForLogin("wrong horse battery staple")!;
const quantile = (values: readonly number[], q: number) => [...values].sort((x, y) => x - y)[Math.floor(q * (values.length - 1))] ?? NaN;
const separation = (x: readonly number[], y: readonly number[]) => x.reduce((sum, v) => sum + y.reduce((n, w) => n + (v > w ? 1 : v === w ? 0.5 : 0), 0), 0) / (x.length * y.length);

const db = await createM3Database();
const pool = db.runtime({ max: 10 });
const hash = await hashPassword(normalizeForLogin("correct horse battery staple")!);
const N = 400;
await addAccounts(db.admin, N, hash);
const replica = (minimumMs: number, phaseMs: number): Replica => ({ pool, gate: new KdfGate({ concurrency: 1, queue: 8, maxWaitMs: 2000 }), minimumMs, phaseMs, dummyHash: hash });
let fresh = 0;

type Flow = "login" | "register";
interface Sample { readonly kind: Kind; readonly total: number; readonly phase: number }
/** About one standard error of a separation when nothing differs. */
const noise = (n: number, m: number) => Math.sqrt((n + m + 1) / (12 * n * m));
function shuffled<T>(values: readonly T[]): T[] {
  const out = [...values];
  for (let i = out.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [out[i], out[j]] = [out[j]!, out[i]!]; }
  return out;
}
/** `clients` requests are always under way, so 9 keep the queue full. Each round has every kind once, in random order. */
async function run(flow: Flow, r: Replica, clients: number): Promise<Sample[]> {
  const samples: Sample[] = [];
  const end = performance.now() + (r.phaseMs ? SECONDS : 3) * 1000;
  let turn = 0;
  let round: Kind[] = [];
  await Promise.all(Array.from({ length: clients }, async (_, client) => {
    await sleep(client * 7);
    while (performance.now() < end) {
      const i = turn++;
      if (i % KINDS.length === 0) round = shuffled(KINDS);
      const kind = round[i % KINDS.length]!;
      const email = kind === "unknown" || kind === "control" ? `FRESH${fresh++}@EXAMPLE.TEST` : emailOf(kind, i % N);
      const phases: Phases = { before: 0, after: 0 };
      const started = performance.now();
      await (flow === "login" ? login : register)(r, email, wrong, phases);
      if (i >= 20) samples.push({ kind, total: performance.now() - started, phase: phases.before + phases.after });
    }
  }));
  await db.admin.query("UPDATE identity.authentication_lockouts SET recent_failures = '{}', lock_level = 0, locked_until = NULL WHERE locked_until < now() + interval '12 hours' OR locked_until IS NULL");
  return samples;
}
const rows: Record<string, unknown>[] = [];
const phaseRows: Record<string, unknown>[] = [];
const parallelRows: Record<string, unknown>[] = [];
const of = (samples: Sample[], kind: Kind, what: "total" | "phase") => samples.filter((s) => s.kind === kind).map((s) => s[what]);
function report(flow: Flow, load: string, design: string, r: Replica, samples: Sample[]) {
  const against = (kind: Kind) => separation(of(samples, kind, "total"), of(samples, "unknown", "total"));
  const worst = REAL.map((kind) => ({ kind, s: against(kind) })).sort((x, y) => Math.abs(y.s - 0.5) - Math.abs(x.s - 0.5))[0]!;
  const totals = samples.map((s) => s.total);
  rows.push({ flow, load, design, "minimum ms": Math.round(r.minimumMs), samples: samples.length, "median ms": Math.round(quantile(totals, 0.5)), "p95 ms": Math.round(quantile(totals, 0.95)), "worst kind": `${worst.s.toFixed(2)} ${worst.kind}`, control: against("control").toFixed(2), "± noise": noise(of(samples, worst.kind, "total").length, of(samples, "unknown", "total").length).toFixed(2) });
}
/** Many logins for one account wait for its lock, which cannot happen to an unknown address. Two replicas, each with four hashes at once, so that the decisions meet. */
async function oneAccount(design: string, phaseMs: number, first: number): Promise<void> {
  const replicas = [1, 2].map(() => ({ ...replica(0, phaseMs), gate: new KdfGate({ concurrency: 4, queue: 16, maxWaitMs: 5000 }) }));
  const samples: Sample[] = [];
  for (let round = 0; round < 15; round++) {
    await Promise.all(shuffled(Array.from({ length: 24 }, (_, i) => i)).map(async (i) => {
      const kind = i < 12 ? "active" : i < 18 ? "unknown" : "control";
      const phases: Phases = { before: 0, after: 0 };
      const started = performance.now();
      await login(replicas[i % 2]!, kind === "active" ? emailOf("active", first + round) : `FRESH${fresh++}@EXAMPLE.TEST`, wrong, phases);
      samples.push({ kind, total: performance.now() - started, phase: phases.after });
    }));
  }
  const unknown = of(samples, "unknown", "phase");
  for (const kind of ["active", "control"] as const) {
    const mine = of(samples, kind, "phase");
    parallelRows.push({ design, kind, samples: mine.length, separation: separation(mine, unknown).toFixed(2), "± noise": noise(mine.length, unknown.length).toFixed(2), "median gap ms": (quantile(mine, 0.5) - quantile(unknown, 0.5)).toFixed(2), "max ms": quantile(mine, 1).toFixed(1) });
  }
}
/** All loads together, because the phase does not contain the queue. */
function reportPhase(flow: Flow, design: string, samples: Sample[]) {
  const unknown = of(samples, "unknown", "phase");
  for (const kind of [...REAL, "control"] as const) {
    const mine = of(samples, kind, "phase");
    phaseRows.push({ flow, design, kind, samples: mine.length, separation: separation(mine, unknown).toFixed(2), "± noise": noise(mine.length, unknown.length).toFixed(2), "median gap ms": (quantile(mine, 0.5) - quantile(unknown, 0.5)).toFixed(2), "p95 ms": quantile(mine, 0.95).toFixed(1), "max ms": quantile(mine, 1).toFixed(1) });
  }
}
try {
  for (let i = 0; i < 10; i++) await login(replica(0, 0), emailOf("active", i), wrong);
  const started = performance.now();
  for (let i = 0; i < 10; i++) await hashPassword(wrong);
  const hashMs = (performance.now() - started) / 10;
  // Half the capacity, and never more than the queue holds.
  const lightClients = Math.max(2, Math.min(8, Math.floor(500 / (2 * hashMs))));
  for (const flow of ["login", "register"] as const) {
    for (const [design, phaseMs] of [["minimum only", 0], ["fixed phases", 100]] as const) {
      const light = replica(500, phaseMs);
      const calm = await run(flow, light, lightClients);
      report(flow, "light", design, light, calm);
      const full = replica(100, phaseMs);
      const samples = await run(flow, full, 9);
      report(flow, "full queue", design, full, samples);
      // The attacker fills the queue so that the work ends just at the minimum: half the answers before it, half after.
      const near = replica(quantile(samples.map((s) => s.total), 0.5), phaseMs);
      const edge = await run(flow, near, 9);
      report(flow, "near the minimum", design, near, edge);
      reportPhase(flow, design, [...calm, ...samples, ...edge]);
    }
  }
  for (const [design, phaseMs, first] of [["minimum only", 0, 300], ["fixed phases", 100, 320]] as const) await oneAccount(design, phaseMs, first);
  console.table(rows);
  console.table(phaseRows);
  console.table(parallelRows);
  console.log(JSON.stringify({ node: process.version, platform: `${process.platform}-${process.arch}`, secondsPerCell: SECONDS, hashMs, lightClients, rows, phaseRows, parallelRows }));
} finally { await db.close(); }
