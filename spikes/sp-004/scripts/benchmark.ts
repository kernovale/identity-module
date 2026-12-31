// Measures one process. Usage: node scripts/benchmark.ts [--json file]
import { writeFileSync } from "node:fs";
import { cpus, totalmem } from "node:os";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
import * as reference from "argon2";
import { KdfGate, KdfOverloadedError } from "../src/kdf-gate.ts";
import { hashPassword, normalizeForLogin, POLICY } from "../src/password.ts";

const PASSWORD = normalizeForLogin("correct horse battery staple")!;
const MIB = 1024 * 1024;
const percentile = (sorted: number[], p: number) => +(sorted[Math.min(sorted.length - 1, Math.ceil(p * sorted.length) - 1)] ?? 0).toFixed(1);

async function measure(concurrency: number, total: number, hash: () => Promise<unknown>) {
  let peak = process.memoryUsage.rss();
  const sampler = setInterval(() => { peak = Math.max(peak, process.memoryUsage.rss()); }, 2);
  const loop = monitorEventLoopDelay({ resolution: 1 });
  loop.enable();
  const latencies: number[] = [];
  let left = total;
  const started = performance.now();
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (left-- > 0) {
      const at = performance.now();
      await hash();
      latencies.push(performance.now() - at);
    }
  }));
  const elapsed = performance.now() - started;
  loop.disable();
  clearInterval(sampler);
  latencies.sort((a, b) => a - b);
  return { concurrency, hashes: total, perSecond: +(total / (elapsed / 1000)).toFixed(1), p50: percentile(latencies, 0.5), p95: percentile(latencies, 0.95),
    p99: percentile(latencies, 0.99), peakRssMiB: Math.round(peak / MIB), eventLoopP99Ms: +(loop.percentile(99) / 1e6).toFixed(1) };
}

const native = () => hashPassword(PASSWORD);
const pkg = () => reference.hash(PASSWORD, { type: reference.argon2id, memoryCost: POLICY.memoryKiB, timeCost: POLICY.passes, parallelism: POLICY.parallelism });
await native(); await pkg(); // warm up

const result: Record<string, unknown> = {
  environment: { date: new Date().toISOString(), node: process.version, openssl: process.versions.openssl, platform: `${process.platform}-${process.arch}`,
    cpu: cpus()[0]?.model ?? "unknown", cores: cpus().length, memoryMiB: Math.round(totalmem() / MIB), constrainedMemoryMiB: Math.round(process.constrainedMemory() / MIB),
    threadpool: process.env["UV_THREADPOOL_SIZE"] ?? "default (4)" },
  policy: POLICY, native: [] as unknown[], package: [] as unknown[],
};
for (const c of [1, 2, 4, 8]) {
  (result["native"] as unknown[]).push(await measure(c, 60, native));
  (result["package"] as unknown[]).push(await measure(c, 60, pkg));
}

// Overload: far more demand than capacity. Work must stay bounded and the rest must be refused quickly.
const limits = { concurrency: 2, queue: 16, maxWaitMs: 2000 };
const gate = new KdfGate(limits);
let served = 0; let refused = 0;
const refusals: number[] = [];
const overload = await measure(200, 200, async () => {
  const at = performance.now();
  try { await gate.run(native); served++; } catch (error) {
    if (!(error instanceof KdfOverloadedError)) throw error;
    refused++; refusals.push(performance.now() - at);
  }
});
result["overload"] = { gate: limits, requests: 200, served, refused, slowestRefusalMs: +Math.max(...refusals).toFixed(1), peakRssMiB: overload.peakRssMiB, eventLoopP99Ms: overload.eventLoopP99Ms };
console.log(JSON.stringify(result, null, 2));
const at = process.argv.indexOf("--json");
if (at > 0) writeFileSync(process.argv[at + 1]!, `${JSON.stringify(result, null, 2)}\n`);
