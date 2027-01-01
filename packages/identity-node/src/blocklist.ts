import { hash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { IdentityUnavailableError, type PasswordBlocklist, type StartupCheck } from "@kernovale/identity-core";

/** SHA-256 of the whole file. `scripts/build-blocklist.mjs` writes the file and prints this value. */
export const BLOCKLIST_SHA256 = "68cd82cad0b7a8f972568d9e0f58d7a09210f3369f09ac184d825ae39f8134ef";
const FILE = new URL("../data/blocklist.txt", import.meta.url);
/** Ends the header with source, version and license. */
const HEADER_END = "\n-----\n";

/**
 * The built-in list: passwords of 15 or more characters from public leaks, in NFC and lower case.
 * Product words and the address are checked by Core. About 15 MB of memory.
 */
export function createPasswordBlocklist(file: URL = FILE): PasswordBlocklist & StartupCheck {
  let loading: Promise<ReadonlySet<string>> | undefined;
  const load = () => loading ??= (async () => {
    const content = await readFile(file);
    if (hash("sha256", content, "hex") !== BLOCKLIST_SHA256) throw new Error("the blocklist is not the released one");
    const text = content.toString("utf8");
    return new Set(text.slice(text.indexOf(HEADER_END) + HEADER_END.length).trimEnd().split("\n"));
  })().catch((error: unknown) => {
    // The next call tries again.
    loading = undefined;
    throw new IdentityUnavailableError("BLOCKLIST_UNAVAILABLE", { cause: error });
  });
  return {
    contains: async (password) => (await load()).has(password),
    check: () => load().then(() => [], () => [{ path: "blocklist", reason: "NOT_READY" } as const]),
  };
}
