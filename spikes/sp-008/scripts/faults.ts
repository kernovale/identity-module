// Puts one fault at a time into a copy of this spike and runs the tests. Every fault must fail at least one.
// Usage, in the spike directory, with SPIKE_ADMIN_URL set: node scripts/faults.ts [first] [count]
import { spawnSync } from "node:child_process";
import { cpSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const O = "src/outbox.ts";
const R = "src/registration.ts";
const held = "WHERE message_id = ${message.message_id}::uuid AND status = 'LEASED' AND claim_token = ${message.claim_token}::uuid`)) === 1;\n}\n\n";
const loose = "WHERE message_id = ${message.message_id}::uuid AND status = 'LEASED'`)) === 1;\n}\n\n";
const due = "END DESC, next_attempt_at, message_id LIMIT ${limit} FOR UPDATE SKIP LOCKED)";
const dead = "ORDER BY expires_at, message_id LIMIT ${limit} FOR UPDATE SKIP LOCKED)";
const faults: readonly (readonly [name: string, file: string, from: string, to: string])[] = [
  ["CONTROL: no change", O, "// EXPERIMENTAL", "// EXPERIMENTAL"],
  ["claim waits for locks", O, due, due.replace(" SKIP LOCKED", "")],
  ["claim does not lock", O, due, due.replace(" FOR UPDATE SKIP LOCKED", "")],
  ["claim has no order", O, due, due.replace("next_attempt_at, message_id ", "next_attempt_at DESC ")],
  ["claim ignores the expiry", O, "AND expires_at > statement_timestamp() AND attempt_count <", "AND attempt_count <"],
  ["claim ignores the attempt limit", O, "AND expires_at > statement_timestamp() AND attempt_count < ${policy.maxAttempts}", "AND expires_at > statement_timestamp() AND ${policy.maxAttempts}::integer > 0"],
  ["claim does not count the attempt", O, "attempt_count = m.attempt_count + 1", "attempt_count = m.attempt_count"],
  ["expired leases are not reclaimed", O, "AND lease_until <= statement_timestamp()))\n         AND expires_at >", "AND false))\n         AND expires_at >"],
  ["sweep waits for locks", O, dead, dead.replace(" SKIP LOCKED", "")],
  ["sweep has no limit", O, dead, dead.replace("LIMIT ${limit}", "LIMIT ${limit} + 1000")],
  ["finish ignores the token", O, `${held}/** Gives`, `${loose}/** Gives`],
  ["release ignores the token", O, `${held}/** Open`, `${loose}/** Open`],
  ["no check before sending", O, 'if (!(await maySend(this.db, this.policy, message))) return "NOT_SENT";', ""],
  ["check ignores the expiry", O, "::uuid\n       AND expires_at > statement_timestamp()", "::uuid"],
  ["check ignores the remaining lease", O, "${policy.deliveryTimeoutMs}::integer * interval '1 millisecond'`);", "${policy.deliveryTimeoutMs}::integer * interval '0 millisecond'`);"],
  ["missing key uses up an attempt", O, "code, true))", "code, false))"],
  ["missing key retries at once", O, "message, backoffMs(this.policy, 1), code", "message, 1, code"],
  ["unreadable payload is final", O, "if (error instanceof EnvelopeMismatchError)", "if (!(error instanceof KeyUnavailableError))"],
  ["envelope is not compared", O, "if (envelope.type !== message.type ||", "if (envelope.v !== 1 &&"],
  ["result write is not repeated", O, "if (attempt >= 3) throw error;", "throw error;"],
  ["timeout depends on the adapter", O, 'reject(new Error("delivery timeout"));', ""],
  ["adapter gets no signal", O, "this.deliver(request, signal)", "this.deliver(request, new AbortController().signal)"],
  ["network inside a transaction", O, "await this.#send({ ...mail, messageId: message.message_id, type: message.type });", "await this.db.$transaction(async (tx) => { await tx.$queryRaw`SELECT 1`; await this.#send({ ...mail, messageId: message.message_id, type: message.type }); });"],
  ["observer can stop the worker", O, "void Promise.resolve().then(() => this.observe(event)).catch(() => undefined);", "void this.observe(event);"],
  ["observer promise is not handled", O, "this.observe(event)).catch(() => undefined);", "this.observe(event));"],
  ["worker with a bad key does not pause", O, "this.#keys.set(keyId, performance.now() + this.policy.backoffBaseMs);", "this.#keys.delete(keyId);"],
  ["messages with a missing key are claimed again", O, 'this.#keys.set(keyId, "UNAVAILABLE");', "this.#keys.delete(keyId);"],
  ["messages with a missing key are not counted", O, "if (waiting > 0)", "if (waiting < 0)"],
  ["a damaged message pauses a proven key", O, 'error instanceof DecryptionError && this.#keys.get(keyId) === "PROVEN"', "false"],
  ["a doubted key is tried with a full batch", O, "claim(this.db, this.policy, 1, retry, true)", "claim(this.db, this.policy, this.policy.concurrency, retry, true)"],
  ["a doubted key without messages blocks the others", O, "claim(this.db, this.policy, 1, retry, true)", "claim(this.db, this.policy, 1, retry.slice(0, 1), true)"],
  ["messages with a doubted key are not counted", O, '["KEY_UNAVAILABLE", "PAYLOAD_UNREADABLE"] as const', '["KEY_UNAVAILABLE"] as const'],
  ["a doubted key is tried with the oldest message", O, "THEN created_at END DESC", "THEN created_at END ASC"],
  ["a doubted key is tried with an unreadable message", O, "THEN last_error IS NOT DISTINCT FROM 'PAYLOAD_UNREADABLE' END", "THEN false END"],
  ["one doubted key stops all keys", O, "skipped.map(([id]) => id));", 'skipped.length > 0 ? ["k1", "k2"] : []);'],
  ["no lock timeout", O, " -c lock_timeout=${String(lockMs)}", ""],
  ["no idle timeout in transactions", O, "-c idle_in_transaction_session_timeout=${String(idleInTransactionMs)} ", ""],
  ["stop does not wait", O, "await running.done;", ""],
  ["purge ignores the age", O, "AND completed_at < statement_timestamp() - ${retentionDays}::integer * interval '1 day'", "AND ${retentionDays}::integer > 0"],
  ["resend does not cancel", R, "await cancelMessages(tx, token.token_id);", ""],
  ["message written after the transaction", R, "    await enqueue(tx, message);\n    await fault.beforeCommit?.();\n  });", "    await fault.beforeCommit?.();\n  });\n  await inTransaction(db, (tx) => enqueue(tx, message));"],
  ["CONTROL: no change", O, "// EXPERIMENTAL", "// EXPERIMENTAL"],
];

const spike = resolve(import.meta.dirname, "..");
const first = Number(process.argv[2] ?? 0);
const count = Number(process.argv[3] ?? faults.length);
let bad = 0;
for (const [index, [name, file, from, to]] of faults.entries()) {
  if (index < first || index >= first + count) continue;
  const copy = `${spike}-fault-${String(process.pid)}`;
  try {
    cpSync(spike, copy, { recursive: true, verbatimSymlinks: true });
    const source = readFileSync(`${copy}/${file}`, "utf8");
    if (source.split(from).length !== 2) throw new Error(`fault does not apply exactly once: ${name}`);
    writeFileSync(`${copy}/${file}`, source.replace(from, () => to));
    const run = spawnSync("npx", ["vitest", "run"], { cwd: copy, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 120_000 });
    const output = run.stdout + run.stderr;
    const failed = [...new Set([...output.matchAll(/FAIL\s+\S+ > (.*)/g)].map((m) => m[1]))];
    const total = /Tests\s+(.*)/.exec(output)?.[1] ?? "no result";
    const unhandled = output.includes("Unhandled Rejection");
    const expected = name.startsWith("CONTROL") ? run.status === 0 : failed.length > 0 || unhandled;
    if (!expected) bad++;
    console.log(`${expected ? "ok " : "BAD"} ${name}: ${total}${failed[0] ? ` | ${failed[0]}` : ""}${unhandled ? " | unhandled rejection" : ""}`);
  } finally {
    rmSync(copy, { recursive: true, force: true });
  }
}
process.exitCode = bad ? 1 : 0;
