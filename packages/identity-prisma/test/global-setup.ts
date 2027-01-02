import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import type { TestProject } from "vitest/node";
import { createServerRoles, type Server } from "./server.js";

declare module "vitest" {
  export interface ProvidedContext { server: Server }
}

/** One set of roles and one migrated template database for the whole run. */
export default async function setup(project: TestProject): Promise<() => Promise<void>> {
  // Fetches the engine when it is missing. `migrate` then checks it by hash.
  const { stdout } = await promisify(execFile)(process.execPath, [fileURLToPath(new URL("../node_modules/prisma/build/index.js", import.meta.url)), "version"],
    { cwd: fileURLToPath(new URL("../", import.meta.url)), env: { ...process.env, CHECKPOINT_DISABLE: "1" } });
  const enginePath = /Schema Engine\s*:.*\(at (.+)\)/.exec(stdout)?.[1];
  if (!enginePath) throw new Error("prisma version names no schema engine");
  const { server, remove } = await createServerRoles(fileURLToPath(new URL(enginePath, new URL("../", import.meta.url))));
  project.provide("server", server);
  return remove;
}
