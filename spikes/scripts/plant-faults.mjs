// Do the tests of a spike notice mistakes? Each fault is planted in a copy next to the spike, never in the spike itself.
// Usage, in spikes/: node scripts/plant-faults.mjs <spike> [copies at once, default 3]
// Reads <spike>/planted-faults.json: { tests: [files], faults: [[name, file, text that occurs once, replacement]] }
import { spawn } from "node:child_process";
import { cpSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const [spike, workers = "3"] = process.argv.slice(2);
if (!/^sp-\d{3}$/.test(spike ?? "")) throw new Error("Name a spike, such as sp-003");
const { tests, faults } = JSON.parse(readFileSync(`${root}${spike}/planted-faults.json`, "utf8"));
const jobs = [["CONTROL, unchanged"], ...faults];
const lines = [];

async function run(index) {
  const [name, file, before, after] = jobs[index];
  const copy = `${root}tmp-fault-${process.pid}-${index}`;
  cpSync(`${root}${spike}`, copy, { recursive: true, verbatimSymlinks: true });
  try {
    if (file) {
      const parts = readFileSync(`${copy}/${file}`, "utf8").split(before);
      if (parts.length !== 2) return `ERROR   ${name}: the text occurs ${parts.length - 1} times`;
      writeFileSync(`${copy}/${file}`, parts.join(after));
    }
    await new Promise((done) => spawn(process.execPath, [`${root}node_modules/vitest/vitest.mjs`, "run", "--reporter=json", "--outputFile=report.json", ...tests], { cwd: copy, stdio: "ignore" }).on("close", done));
    const results = JSON.parse(readFileSync(`${copy}/report.json`, "utf8")).testResults.flatMap((t) => t.assertionResults);
    const failed = results.filter((t) => t.status === "failed");
    const good = results.length > 0 && (file ? failed.length > 0 : failed.length === 0);
    return `${good ? "ok     " : "PROBLEM"} ${name}: ${failed.length} of ${results.length} tests fail${failed[0] ? `, first "${failed[0].title}"` : ""}`;
  } catch (error) { return `ERROR   ${name}: ${error.message}`; } finally { rmSync(copy, { recursive: true }); }
}
let next = 0;
await Promise.all(Array.from({ length: Number(workers) }, async () => { while (next < jobs.length) { const i = next++; lines[i] = await run(i); } }));
console.log(lines.join("\n"));
const bad = lines.filter((line) => !line.startsWith("ok")).length;
console.log(`${spike}: ${faults.length} faults, ${bad} problems`);
process.exitCode = bad ? 1 : 0;
