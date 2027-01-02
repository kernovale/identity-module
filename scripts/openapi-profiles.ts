// Makes one OpenAPI file for each transport profile from the full design. Run `pnpm openapi` after a change; a contract test compares the files.
//
// x-implemented         on an operation: it exists. Others are left out.
// x-profiles            on anything: only in these profiles.
// x-by-profile          on a schema or body: what stands here in each profile.
// x-security-by-profile on an operation: replaces `security`.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse, stringify } from "yaml";

export const PROFILES = ["WEB_BFF", "BROWSER_COOKIE", "NATIVE_TOKEN"] as const;
export type Profile = (typeof PROFILES)[number];
type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);

const directory = new URL("../docs/api/", import.meta.url);
export const fileOf = (profile: Profile): URL => new URL(`openapi.v1.${profile.toLowerCase().replace("_", "-")}.yaml`, directory);

const SCHEMES: Readonly<Record<Profile, readonly string[]>> = { WEB_BFF: ["bffSession"], BROWSER_COOKIE: ["bearerAuth", "refreshCookie"], NATIVE_TOKEN: ["bearerAuth"] };
const OMITTED = Symbol("omitted");

function select(value: unknown, profile: Profile): unknown {
  if (Array.isArray(value)) return value.map((item) => select(item, profile)).filter((item) => item !== OMITTED);
  if (!isObject(value)) return value;
  const { "x-profiles": only, "x-by-profile": variants } = value;
  if (Array.isArray(only) && !only.includes(profile)) return OMITTED;
  if (isObject(variants)) return profile in variants ? select(variants[profile], profile) : OMITTED;
  return Object.fromEntries(Object.entries(value).filter(([name]) => !name.startsWith("x-")).map(([name, item]) => [name, select(item, profile)] as const).filter(([, item]) => item !== OMITTED));
}

function securityOf(operation: Json, profile: Profile): unknown {
  const fixed = operation["x-security-by-profile"];
  if (isObject(fixed)) return fixed[profile];
  return (operation["security"] as Json[]).filter((item) => Object.keys(item).every((name) => SCHEMES[profile].includes(name)));
}

/** Names every component that the operations reach. */
function prune(document: Json): Json {
  const components = document["components"] as Record<string, Json>;
  const used = new Set<string>();
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) { value.forEach(visit); return; }
    if (!isObject(value)) return;
    const reference = value["$ref"];
    if (typeof reference === "string" && !used.has(reference)) {
      used.add(reference);
      const [, , kind = "", name = ""] = reference.split("/");
      visit(components[kind]?.[name]);
    }
    Object.values(value).forEach(visit);
  };
  visit(document["paths"]);
  for (const item of Object.values(document["paths"] as Record<string, Record<string, { security: Json[] }>>).flatMap((path) => Object.values(path))) {
    for (const scheme of item.security.flatMap((entry) => Object.keys(entry))) used.add(`#/components/securitySchemes/${scheme}`);
  }
  const kept = Object.entries(components).map(([kind, items]) => [kind, Object.fromEntries(Object.entries(items).filter(([name]) => used.has(`#/components/${kind}/${name}`)))] as const);
  return { ...document, components: Object.fromEntries(kept.filter(([, items]) => Object.keys(items).length > 0)) };
}

export function buildProfile(profile: Profile): string {
  const design = parse(readFileSync(new URL("openapi.v1.yaml", directory), "utf8")) as Json & { info: Json; paths: Record<string, Record<string, Json>> };
  const paths = Object.entries(design.paths).map(([path, operations]) => [path, Object.fromEntries(Object.entries(operations)
    .filter(([, operation]) => operation["x-implemented"] === true)
    .map(([method, operation]) => [method, select({ ...operation, security: securityOf(operation, profile) }, profile)] as const)
    .filter(([, operation]) => operation !== OMITTED))] as const).filter(([, operations]) => Object.keys(operations).length > 0);
  const document = prune({
    openapi: design["openapi"],
    info: { title: `Kernovale Identity Module API, profile ${profile}`, version: design.info["version"],
      description: "Made by scripts/openapi-profiles.ts, do not edit. Every other path or method under the server URL answers 404 RESOURCE_NOT_FOUND." },
    servers: design["servers"],
    paths: Object.fromEntries(paths),
    components: select(design["components"], profile),
  });
  return stringify(document, { aliasDuplicateObjects: false, lineWidth: 0 });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) for (const profile of PROFILES) writeFileSync(fileOf(profile), buildProfile(profile));
