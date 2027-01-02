// What a client can see of a refused login over HTTP. First two processes of the example application with the default limits. On a fast machine their work always
// ends before the minimum answer time, so then two servers in this process with a shorter minimum: one that the work exceeds, and one that it just reaches.
// A measurement, not a gate. On a quiet machine, after `pnpm build`: `pnpm measure:timing tests/timing/login-http.test.ts`. Takes about twelve minutes.
import { afterAll, beforeAll, expect, it } from "vitest";
import { createIdentity } from "../../packages/identity-core/dist/index.js";
import { createNodeSecurity } from "../../packages/identity-node/src/index.js";
import { newKey, newSigningKey } from "../../packages/identity-node/test/support.js";
import { closeAll, CONFIRM, FROM_PAGE, LOGIN, PAGE, post, REGISTER, start } from "../../packages/identity-nestjs/test/support.js";
import { createSmtpServer, readMail, type TestSmtpServer } from "../../packages/identity-node/test/smtp-server.js";
import { createDatabase, type TestDatabase } from "../../packages/identity-prisma/test/support.js";
import { exampleIn } from "../database/processes.js";
import { quantile, separation } from "./statistics.js";

/** For each process, and there are two. */
const ROUNDS = Number(process.env["TIMING_ROUNDS"] ?? 30);
const PASSWORD = "violet harbour lantern";
const WRONG = "a wrong long password";
/** `control` is unknown as well. How far it is from 0.5 shows the noise. */
const KINDS = ["unknown", "control", "pending", "active", "suspended", "locked"] as const;
type Kind = (typeof KINDS)[number];
const KNOWN = KINDS.slice(2);

let db: TestDatabase;
let smtp: TestSmtpServer;
const example = exampleIn();
beforeAll(async () => { db = await createDatabase(); smtp = await createSmtpServer(); });
afterAll(async () => { await closeAll(); example.kill(); await smtp.close(); await db.close(); });

it("measures", { timeout: 1_800_000 }, async () => {
  const env: Record<string, string> = { ...await example.environment(db.url("runtime"), smtp.port), IDENTITY_TRUSTED_PROXIES: "127.0.0.1" };
  const replicas = [example.run("api", env), example.run("api", env)];
  const worker = example.run("worker", env);
  await worker.event("WORKER_STARTED");
  let ports = await Promise.all(replicas.map(async (api) => Number((await api.event("API_STARTED"))["port"])));
  let origin = env["WEB_ORIGIN"] ?? "";
  let client = 0;
  const call = async (replica: number, path: string, body: object) => {
    client++;
    return post(ports[replica] ?? 0, path, body, { ...FROM_PAGE, origin, "x-forwarded-for": `10.${String(client >> 16)}.${String((client >> 8) & 255)}.${String(client & 255)}` });
  };

  // One account of each kind for each process, so that the two measurements do not meet at a row. Activated as a user would do it.
  for (const replica of [0, 1]) for (const kind of KNOWN) {
    const email = `${kind}${String(replica)}@example.test`;
    expect((await call(replica, REGISTER, { email, password: PASSWORD })).status).toBe(202);
    await expect.poll(() => smtp.mails.length, { timeout: 15_000 }).toBe(replica * KNOWN.length + KNOWN.indexOf(kind) + 1);
    const proofToken = /#proof=([\w-]+)/.exec(readMail(smtp.mails.at(-1)?.data ?? "").text)?.[1];
    if (kind !== "pending") expect((await call(replica, CONFIRM, { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken, password: PASSWORD })).status).toBe(204);
  }
  worker.child.kill("SIGTERM");
  await worker.ended;
  const like = "account_id IN (SELECT account_id FROM identity.account_email_claims WHERE normalized_email LIKE $1)";
  await db.query(`UPDATE identity.accounts SET status = 'SUSPENDED' WHERE ${like}`, ["SUSPENDED%"]);
  await db.query(`INSERT INTO identity.authentication_lockouts (lockout_id, account_id, category, lock_level, locked_until, updated_at) SELECT gen_random_uuid(), account_id, 'PASSWORD', 5, now() + interval '1 day', now() FROM identity.accounts WHERE ${like}`, ["LOCKED%"]);
  /** So that `active` never becomes `locked`. */
  const forgive = () => db.query(`DELETE FROM identity.authentication_lockouts WHERE ${like}`, ["ACTIVE%"]);

  let fresh = 0;
  const addressOf = (kind: Kind, replica: number) => kind === "unknown" || kind === "control" ? `nobody${String(fresh++)}@example.test` : `${kind}${String(replica)}@example.test`;
  /** Undefined when the queue was full, which depends on no account. */
  const probe = async (replica: number, email: string): Promise<number | undefined> => {
    const started = performance.now();
    const { status } = await call(replica, LOGIN, { email, password: WRONG });
    const elapsed = performance.now() - started;
    if (status !== 503) expect(status).toBe(400);
    return status === 503 ? undefined : elapsed;
  };
  const table = (situation: string, times: Record<Kind, number[]>, refused = 0) => KINDS.slice(1).map((kind) => ({ situation, account: kind, answers: times[kind].length, median: quantile(times[kind], 0.5).toFixed(1), p90: quantile(times[kind], 0.9).toFixed(1),
    unknown: quantile(times.unknown, 0.5).toFixed(1), separation: separation(times[kind], times.unknown).toFixed(2), refused }));
  const noTimes = (): Record<Kind, number[]> => ({ unknown: [], control: [], pending: [], active: [], suspended: [], locked: [] });

  /** One client asks after the other, while `others` more keep the queue of the same process busy. */
  const measure = async (situation: string, others: number) => {
    const times = noTimes();
    let [refused, running] = [0, true];
    const load = [0, 1].flatMap((replica) => Array.from({ length: others }, async () => { while (running) await probe(replica, addressOf("unknown", replica)); }));
    await Promise.all([0, 1].map(async (replica) => {
      for (let round = -3; round < ROUNDS; round++) {
        await forgive();
        // In random order, because an answer also depends on the one before it.
        for (const { kind } of KINDS.map((kind) => ({ kind, place: Math.random() })).sort((a, b) => a.place - b.place)) {
          let elapsed: number | undefined;
          while ((elapsed = await probe(replica, addressOf(kind, replica))) === undefined) refused++;
          if (round >= 0) times[kind].push(elapsed);
        }
      }
    }));
    running = false;
    await Promise.all(load);
    return table(situation, times, refused);
  };
  /** Eight logins at once for one address, four on each process. They belong together, so one round counts as one sample: its slowest answer. */
  const together = async () => {
    const times = noTimes();
    for (let round = -2; round < ROUNDS; round++) for (const { kind } of KINDS.map((kind) => ({ kind, place: Math.random() })).sort((a, b) => a.place - b.place)) {
      await forgive();
      const email = addressOf(kind, 0);
      const answers = await Promise.all(Array.from({ length: 8 }, (_, i) => probe(i % 2, email)));
      if (round >= 0) times[kind].push(Math.max(...answers.map((elapsed) => elapsed ?? 0)));
    }
    return table("8 at once", times);
  };
  /** The same code with another minimum, for which the example has no setting. */
  const serve = async (minimumAnswerMs: number) => {
    await closeAll();
    const persistence = db.replica();
    ports = await Promise.all([0, 1].map(async () => (await start(await createIdentity({ verification: { confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: ["127.0.0.1"], limits: { minimumAnswerMs } }, (configuration) => {
      const security = createNodeSecurity(configuration, { keys: { outbox: [newKey("o1")], rateLimit: [newKey("r1")], accessToken: [newSigningKey("a1")] } });
      return { ...security, unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, sessionAccess: persistence.sessionAccess, refusals: persistence.refusals, observe: () => undefined, checks: [...security.checks, persistence.check] };
    }))).port));
    origin = PAGE;
  };
  const only = process.env["TIMING_ONLY"];
  if (only === "together, defaults") { console.table(await together()); return; }
  const rows = only !== undefined ? [] : [...await measure("idle", 0), ...await together(), ...await measure("8 others", 8), ...await measure("12 others", 12)];
  for (const { child } of replicas) child.kill("SIGTERM");
  await Promise.all(replicas.map(({ ended }) => ended));
  await serve(100);
  if (only === "together") { console.table(await together()); return; }
  rows.push(...await measure("beyond the minimum", 0), ...await together());
  const busy = await measure("beyond, 6 others", 6);
  // Half of the answers would take longer than this minimum, half would not.
  const near = Math.round(Number(busy[0]?.unknown));
  await serve(near);
  rows.push(...busy, ...await measure(`near ${String(near)} ms, 6 others`, 6));
  console.table(rows);
});
