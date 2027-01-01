// Builds data/blocklist.txt from the approved source (M1 decision 4). Not part of the package.
// Usage: node scripts/build-blocklist.mjs <ignis-10M.txt> <LICENSE>
import console from "node:console";
import { hash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import process from "node:process";
import { URL } from "node:url";

const SOURCE = {
  url: "https://github.com/ignis-sec/Pwdb-Public",
  commit: "9b53917431ed5cd57cd6cbec8c3a19cf9a5cd8dd",
  file: "wordlists/ignis-10M.txt",
  sha256: "18dc49ca32b62455a61e3398f4ab9f93eb700ff142fa0d4b9fd11a727f3b80e4",
};
const [, , listPath = "", licensePath = ""] = process.argv;
const source = readFileSync(listPath);
if (hash("sha256", source, "hex") !== SOURCE.sha256) throw new Error("this is not the approved source file");

const entries = new Set();
for (const line of source.toString("utf8").split("\n")) {
  const password = line.normalize("NFC");
  const length = Array.from(password).length;
  // Shorter or longer ones are refused anyway. Email addresses may belong to real people.
  if (length >= 15 && length <= 128 && !/\p{Cc}/u.test(password) && !/[^\s@]@[^\s@]+\.[^\s@]/.test(password)) entries.add(password.toLowerCase());
}
const body = [...entries].sort().join("\n") + "\n";
const text = `Common passwords of 15 to 128 characters, in NFC and lower case. One per line, after the line of hyphens.
Source: ${SOURCE.url}, ${SOURCE.file}
Version: commit ${SOURCE.commit}
SHA-256 of the source: ${SOURCE.sha256}
Changes: other lengths, control characters, duplicates and email addresses removed.
Entries: ${String(entries.size)}

${readFileSync(licensePath, "utf8").trim()}
-----
${body}`;
writeFileSync(new URL("../data/blocklist.txt", import.meta.url), text);
console.log(`${String(entries.size)} entries, BLOCKLIST_SHA256 = ${hash("sha256", text, "hex")}`);
