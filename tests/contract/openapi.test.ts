// Real answers of the adapter against the OpenAPI file of each profile, in both directions.
import { readFileSync } from "node:fs";
import { Ajv2020, type ValidateFunction } from "ajv/dist/2020.js";
import { afterEach, describe, expect, it } from "vitest";
import { parse } from "yaml";
import { IdentityUnavailableError, type ConfirmationError, type IdentityModule, type ValidationIssue } from "../../packages/identity-core/dist/index.js";
import type { TransportProfile } from "../../packages/identity-nestjs/src/index.js";
import { BASE, BEARER, closeAll, CONFIRM, cookiesOf, CREDENTIALS, CURRENT, fakeIdentity, FROM_PAGE, LOGIN, LOGOUT, post, REFRESH, REGISTER, RESEND, send, SESSIONS, start, transportOf, type Answer } from "../../packages/identity-nestjs/test/support.js";
import { buildProfile, fileOf, PROFILES } from "../../scripts/openapi-profiles.js";

interface Response { readonly $ref?: string; readonly headers?: Record<string, { $ref?: string }>; readonly content?: Record<string, { schema: { $ref: string } }> }
interface Operation {
  readonly operationId: string; readonly security: Record<string, unknown>[]; readonly parameters?: { $ref?: string }[];
  readonly requestBody?: { required: boolean; content: Record<string, { schema: { $ref: string } }> }; readonly responses: Record<string, Response>;
}
interface Document { readonly servers: { url: string }[]; readonly paths: Record<string, Record<string, Operation>>; readonly components: { schemas: Record<string, { properties?: Record<string, unknown> }>; responses: Record<string, Response>; securitySchemes: object } }
const read = (file: URL) => parse(readFileSync(file, "utf8")) as Document;
const design = read(new URL("../../docs/api/openapi.v1.yaml", import.meta.url));

const ajv = new Ajv2020({ strict: false, allErrors: true, formats: { email: /^[^@\s]+@[^@\s]+$/, uri: (text: string) => URL.canParse(text), password: true, "date-time": true, uuid: true } });

function contractOf(profile: TransportProfile) {
  const document = read(fileOf(profile));
  if (!ajv.getSchema(`${profile}#/components/schemas/Problem`)) ajv.addSchema(document, profile);
  const schema = (reference: string): ValidateFunction => {
    const found = ajv.getSchema(`${profile}${reference}`);
    if (!found) throw new Error(`no schema ${reference}`);
    return found;
  };
  const operation = (path: string, method = "post"): Operation => {
    const found = document.paths[path.slice(document.servers[0]?.url.length)]?.[method];
    if (!found) throw new Error(`${path} is not in the file of ${profile}`);
    return found;
  };
  /** Status, type, body and headers must be described for this route. */
  const expectDocumented = (path: string, answer: Answer, method = "post"): void => {
    const listed = operation(path, method).responses[String(answer.status)];
    expect(listed, `${profile} ${path} ${String(answer.status)}`).toBeDefined();
    const response = listed?.$ref === undefined ? listed : document.components.responses[listed.$ref.split("/").at(-1) ?? ""];
    const type = answer.headers["content-type"]?.split(";")[0];
    expect(Object.keys(response?.content ?? {})).toEqual(type === undefined ? [] : [type]);
    if (type !== undefined) {
      const validate = schema(response?.content?.[type]?.schema.$ref ?? "");
      expect(validate(answer.json), JSON.stringify([validate.errors, answer.json])).toBe(true);
    }
    const headers = Object.keys(response?.headers ?? {});
    expect(headers).toContain("Cache-Control");
    expect(answer.headers["cache-control"]).toBe("no-store");
    for (const name of ["Retry-After", "WWW-Authenticate"]) expect(name.toLowerCase() in answer.headers, name).toBe(headers.includes(name));
    // A refused refresh without a cookie has nothing to clear.
    if (answer.headers["set-cookie"]) expect(headers).toContain("Set-Cookie");
  };
  return { document, schema, operation, expectDocumented };
}

describe.each(PROFILES)("the file of %s", (profile) => {
  it("is what scripts/openapi-profiles.ts makes. Run `pnpm openapi`", () => { expect(readFileSync(fileOf(profile), "utf8")).toBe(buildProfile(profile)); });
  it("holds no reference to something that is missing, no mark of the design and no alias", () => {
    const text = readFileSync(fileOf(profile), "utf8");
    const { document } = contractOf(profile);
    const references = new Set([...text.matchAll(/\$ref: "(#[^"]+)"/g)].map(([, reference = ""]) => reference));
    expect(references.size).toBeGreaterThan(20);
    for (const reference of references) expect(reference.slice(2).split("/").reduce<unknown>((at, name) => (at as Record<string, unknown> | undefined)?.[name], document), reference).toBeDefined();
    expect(text).not.toMatch(/^\s*(?:- )?"?x-|[:-] [&*]\w|\bnull$/m);
  });
  it("names the operations and credentials of this profile only", () => {
    const { document } = contractOf(profile);
    const operations = Object.values(document.paths).flatMap((path) => Object.values(path));
    const all = ["register", "login", "verifyEmail", "resendVerification", "refresh", "logout", "currentSession", "listSessions"];
    expect(operations.map(({ operationId }) => operationId)).toEqual(profile === "WEB_BFF" ? all.filter((name) => name !== "refresh") : all);
    const schemes = { WEB_BFF: ["bffSession"], BROWSER_COOKIE: ["bearerAuth", "refreshCookie"], NATIVE_TOKEN: ["bearerAuth"] };
    expect(Object.keys(document.components.securitySchemes).sort()).toEqual(schemes[profile]);
    expect(operations.filter(({ parameters }) => parameters?.some(({ $ref }) => $ref?.endsWith("/Csrf"))).map(({ operationId }) => operationId))
      .toEqual({ WEB_BFF: ["login", "logout"], BROWSER_COOKIE: ["login", "refresh", "logout"], NATIVE_TOKEN: [] }[profile]);
  });
});

afterEach(closeAll);
const LINK = { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken: "proof", password: "violet harbour lantern" };
const VALID: Record<string, object> = { [REGISTER]: { email: "owner@example.test", password: "violet harbour lantern" }, [RESEND]: { email: "owner@example.test" }, [CONFIRM]: LINK };
type Failure = ConfirmationError | { readonly code: "SESSION_INVALID" | "ACCESS_TOKEN_EXPIRED" };
const failing = (error: Failure | Error): IdentityModule => {
  const answer = () => (error instanceof Error ? Promise.reject(error) : Promise.resolve({ ok: false as const, error }));
  const { identity } = fakeIdentity();
  return { ...identity, authentication: { register: answer as never, login: answer as never }, emails: { resendVerification: answer as never, confirmVerification: answer as never }, sessions: { ...identity.sessions, refresh: answer as never, logout: answer as never, current: answer as never, list: answer as never } };
};
const serve = async (profile: TransportProfile, identity: IdentityModule = fakeIdentity().identity) => ({ ...contractOf(profile), ...await start(identity, { transport: transportOf(profile) }) });

describe.each(PROFILES.flatMap((profile) => Object.entries(VALID).map(([path, body]) => [profile, path, body] as const)))("%s %s", (profile, path, body) => {
  it("success", async () => {
    const { port, expectDocumented } = await serve(profile);
    const answer = await post(port, path, body);
    expect(answer.status).toBe(path === CONFIRM ? 204 : 202);
    expectDocumented(path, answer);
  });
  const errors: [number, ConfirmationError | Error][] = [
    [400, { code: "VALIDATION_FAILED", issues: (["MALFORMED", "WRONG_MODE", "TOO_SHORT", "TOO_LONG", "TOO_PREDICTABLE", "BLOCKLISTED"] satisfies ValidationIssue["reason"][]).flatMap((reason) => (["email", "password", "newPassword", "proof"] as const).map((field) => ({ field, reason }))) }],
    [429, { code: "RATE_LIMIT_EXCEEDED", retryAfterSeconds: 60 }],
    [500, new TypeError("x")],
    [503, new IdentityUnavailableError("DATABASE_UNAVAILABLE")],
    ...(path === CONFIRM ? [[400, { code: "INVALID_CHALLENGE" }], [400, { code: "AUTHENTICATION_FAILED" }]] as [number, ConfirmationError][] : []),
  ];
  it.each(errors)("%i: %o", async (status, error) => {
    const { port, expectDocumented } = await serve(profile, failing(error));
    const answer = await post(port, path, body);
    expect(answer.status).toBe(status);
    expectDocumented(path, answer);
  });
  it("400, 413 and 415 of the adapter", async () => {
    const { port, expectDocumented } = await serve(profile);
    const answers = [await post(port, path, {}), await post(port, path, { more: 1 }), await post(port, path, "{"), await post(port, path, { more: "x".repeat(20_000) }), await send(port, path, { chunks: ["{}"] })];
    expect(answers.map(({ status }) => status)).toEqual([400, 400, 400, 413, 415]);
    for (const answer of answers) expectDocumented(path, answer);
  });
});

describe.each(PROFILES)("%s: login and sessions", (profile) => {
  const native = profile === "NATIVE_TOKEN";
  const ACCOUNT = { email: "owner@example.test", password: "violet harbour lantern" };
  const cookie = `__Host-identity_refresh=${CREDENTIALS.refreshToken}`;
  const browser: Record<string, string> = native ? {} : { ...FROM_PAGE, cookie };
  const TOKEN = native ? { refreshToken: CREDENTIALS.refreshToken } : {};
  const changes: [string, object][] = [[LOGIN, ACCOUNT], ...(profile === "WEB_BFF" ? [] : [[REFRESH, TOKEN] as [string, object]]), [LOGOUT, TOKEN]];
  /** What a signed-in client sends. */
  const signIn = async (port: number): Promise<Record<string, string>> => (profile === "WEB_BFF" ? { cookie: cookiesOf(await post(port, LOGIN, ACCOUNT, browser))[0] ?? "" } : BEARER);

  it("success", async () => {
    const { port, expectDocumented } = await serve(profile);
    for (const [path, body] of changes) {
      const answer = await post(port, path, body, browser);
      expect(answer.status).toBe(path === LOGOUT ? 204 : 200);
      expectDocumented(path, answer);
    }
    const headers = await signIn(port);
    for (const path of [CURRENT, SESSIONS]) {
      const answer = await send(port, path, { method: "GET", headers });
      expect(answer.status).toBe(200);
      expectDocumented(path, answer, "get");
    }
  });
  it("400, 401, 403, 413 and 415 of the adapter", async () => {
    const { port, expectDocumented } = await serve(profile);
    for (const [path, body] of changes) {
      const wrong = native ? { origin: "https://app.example.test" } : { ...browser, origin: "https://other.example.test" };
      const answers = [await post(port, path, { ...body, more: 1 }, browser), await post(port, path, "{", browser), await post(port, path, { more: "x".repeat(20_000) }, browser), await send(port, path, { headers: browser, chunks: ["{}"] }), await post(port, path, body, wrong)];
      expect(answers.map(({ status }) => status)).toEqual([400, 400, 413, 415, 403]);
      for (const answer of answers) expectDocumented(path, answer);
    }
    for (const path of [CURRENT, SESSIONS]) {
      const answer = await send(port, path, { method: "GET" });
      expect(answer.status).toBe(401);
      expectDocumented(path, answer, "get");
      if (native) expectDocumented(path, await send(port, path, { method: "GET", headers: { ...BEARER, origin: "null" } }), "get");
    }
  });
  it("every error of Core", async () => {
    const issues = (["limit", "cursor"] as const).map((field) => ({ field, reason: "MALFORMED" as const }));
    const validation = { code: "VALIDATION_FAILED", issues: (["email", "password"] as const).map((field) => ({ field, reason: "MALFORMED" as const })) } as const;
    const limited = { code: "RATE_LIMIT_EXCEEDED", retryAfterSeconds: 60 } as const;
    const invalid = { code: "SESSION_INVALID" } as const;
    const outages = [[500, new TypeError("x")], [503, new IdentityUnavailableError("DATABASE_UNAVAILABLE")], [503, new IdentityUnavailableError("OUTCOME_UNKNOWN")]] as const;
    const errors: Record<string, readonly (readonly [number, Failure | Error])[]> = {
      [LOGIN]: [[400, validation], [400, { code: "AUTHENTICATION_FAILED" }], [429, limited], ...outages],
      [REFRESH]: [[401, invalid], [429, limited], ...outages],
      // A BFF calls Core only for a session that it has stored.
      [LOGOUT]: profile === "WEB_BFF" ? [] : [[401, invalid], [401, { code: "ACCESS_TOKEN_EXPIRED" }], ...outages],
    };
    for (const [path, body] of changes) for (const [status, error] of errors[path] ?? []) {
      const { port, expectDocumented } = await serve(profile, failing(error));
      const answer = await post(port, path, body, browser);
      expect(answer.status).toBe(status);
      expectDocumented(path, answer);
    }
    for (const [path, list] of [[CURRENT, [[401, invalid], ...outages]], [SESSIONS, [[400, { code: "VALIDATION_FAILED", issues }], [401, invalid], ...outages]]] as const) for (const [status, error] of list) {
      const { identity } = fakeIdentity();
      const { current, list: pages } = failing(error).sessions as unknown as Record<string, never>;
      // Signing in must still work.
      const { port, expectDocumented } = await serve(profile, { ...identity, sessions: { ...identity.sessions, current: current as never, list: pages as never } });
      const answer = await send(port, path, { method: "GET", headers: await signIn(port) });
      expect(answer.status).toBe(status);
      expectDocumented(path, answer, "get");
    }
  }, 30_000);
});

it.each(PROFILES)("%s: the adapter and the schema accept the same bodies", async (profile) => {
  const email = "owner@example.test";
  const password = "violet harbour lantern";
  const values: Record<string, unknown[]> = {
    verificationAction: [undefined, "CONFIRM_EXISTING_CREDENTIAL", "RESTART_REGISTRATION", "OTHER"], proofToken: [undefined, "p", ""], email: [undefined, email, 1],
    code: [undefined, "123456"], password: [undefined, password, ""], newPassword: [undefined, password], extra: [undefined, 1],
    deviceName: [undefined, "Laptop", 1, null], deviceToken: [undefined, "d", ""], refreshToken: [undefined, "r", "", 1],
  };
  const combine = (...names: string[]): Record<string, unknown>[] => names.reduce<Record<string, unknown>[]>((all, name) => all.flatMap((body) => (values[name] ?? []).map((value) => (value === undefined ? body : { ...body, [name]: value }))), [{}]);
  const { identity, confirm } = fakeIdentity();
  const { port, schema, operation } = await serve(profile, identity);
  const accepted: Record<string, number> = {};
  const account = combine("email", "password", "extra");
  const session = combine("refreshToken", "extra");
  for (const [path, bodies] of [
    [CONFIRM, combine("verificationAction", "proofToken", "email", "code", "password", "newPassword", "extra")], [REGISTER, account], [RESEND, account],
    [LOGIN, combine("email", "password", "deviceName", "deviceToken", "extra")], ...(profile === "WEB_BFF" ? [] : [[REFRESH, session] as const]), [LOGOUT, session],
  ] as const) {
    const validate = schema(operation(path).requestBody?.content["application/json"]?.schema.$ref ?? "");
    for (let at = 0; at < bodies.length; at += 50) {
      await Promise.all(bodies.slice(at, at + 50).map(async (body) => {
        const { status } = await post(port, path, body, profile === "NATIVE_TOKEN" ? {} : { ...FROM_PAGE, cookie: "__Host-identity_refresh=r" });
        expect(status < 300, `${path} ${JSON.stringify(body)} ${String(status)}`).toBe(validate(body));
        if (status < 300) accepted[path] = (accepted[path] ?? 0) + 1;
      }));
    }
  }
  expect(confirm).toHaveBeenCalledTimes(4);
  const expected = profile === "NATIVE_TOKEN" ? { [LOGIN]: 4, [REFRESH]: 1, [LOGOUT]: 2 } : { [LOGIN]: 2, ...(profile === "BROWSER_COOKIE" && { [REFRESH]: 1 }), [LOGOUT]: 1 };
  expect(accepted).toEqual({ [CONFIRM]: 4, [REGISTER]: 1, [RESEND]: 1, ...expected });
});

it.each(PROFILES)("%s: serves every route of its file, and of the design nothing else", async (profile) => {
  const { identity } = fakeIdentity();
  const { port, document } = await serve(profile, identity);
  const open: string[] = [];
  for (const [path, methods] of Object.entries(design.paths)) {
    for (const method of Object.keys(methods)) {
      const full = `${BASE}${path.replaceAll(/\{\w+\}/g, "6f1c1c1e-7a52-4d0e-9d1b-0d9a4c2f5b11")}`;
      const answer = await send(port, full, { method: method.toUpperCase(), headers: { "content-type": "application/json" }, chunks: method === "get" ? [] : ["{}"] });
      if (answer.status !== 404) open.push(`${method} ${path}`);
      else expect(answer.json["code"]).toBe("RESOURCE_NOT_FOUND");
    }
  }
  expect(open.sort()).toEqual(Object.entries(document.paths).flatMap(([path, methods]) => Object.keys(methods).map((method) => `${method} ${path}`)).sort());
});
