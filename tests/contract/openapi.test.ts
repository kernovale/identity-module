// Real answers of the adapter against the OpenAPI file, in both directions.
import { readFileSync } from "node:fs";
import { Ajv2020, type ValidateFunction } from "ajv/dist/2020.js";
import { afterEach, describe, expect, it } from "vitest";
import { parse } from "yaml";
import { IdentityUnavailableError, type ConfirmationError, type IdentityModule, type ValidationIssue } from "../../packages/identity-core/dist/index.js";
import { closeAll, CONFIRM, fakeIdentity, post, REGISTER, RESEND, send, start, type Answer } from "../../packages/identity-nestjs/test/support.js";

interface Response { readonly $ref?: string; readonly headers?: Record<string, { $ref?: string }>; readonly content?: Record<string, { schema: { $ref: string } }> }
interface Operation { readonly requestBody: { content: Record<string, { schema: { $ref: string } }> }; readonly responses: Record<string, Response> }
interface Document { readonly servers: { url: string }[]; readonly paths: Record<string, Record<string, Operation>>; readonly components: { schemas: Record<string, { properties?: Record<string, unknown> }>; responses: Record<string, Response> } }
const document = parse(readFileSync(new URL("../../docs/api/openapi.v1.yaml", import.meta.url), "utf8")) as Document;

const ajv = new Ajv2020({ strict: false, allErrors: true, formats: { email: /^[^@\s]+@[^@\s]+$/, uri: (text: string) => URL.canParse(text), password: true, "date-time": true, uuid: true } });
ajv.addSchema(document, "api");
const schema = (reference: string): ValidateFunction => {
  const found = ajv.getSchema(`api${reference}`);
  if (!found) throw new Error(`no schema ${reference}`);
  return found;
};
const operation = (path: string): Operation => {
  const found = document.paths[path.slice(document.servers[0]?.url.length)]?.["post"];
  if (!found) throw new Error(`${path} is not in the OpenAPI file`);
  return found;
};

/** Status, type, body and headers must be described for this route. */
function expectDocumented(path: string, answer: Answer): void {
  const listed = operation(path).responses[String(answer.status)];
  expect(listed, `${path} ${String(answer.status)}`).toBeDefined();
  const response = listed?.$ref === undefined ? listed : document.components.responses[listed.$ref.split("/").at(-1) ?? ""];
  const type = answer.headers["content-type"]?.split(";")[0];
  expect(Object.keys(response?.content ?? {})).toEqual(type === undefined ? [] : [type]);
  if (type !== undefined) {
    const validate = schema(response?.content?.[type]?.schema.$ref ?? "");
    expect(validate(answer.json), JSON.stringify(validate.errors)).toBe(true);
  }
  expect(Object.keys(response?.headers ?? {})).toContain("Cache-Control");
  expect(answer.headers["cache-control"]).toBe("no-store");
  expect("retry-after" in answer.headers).toBe(Object.hasOwn(response?.headers ?? {}, "Retry-After"));
}

afterEach(closeAll);
const LINK = { verificationAction: "CONFIRM_EXISTING_CREDENTIAL", proofToken: "proof", password: "violet harbour lantern" };
const VALID: Record<string, object> = { [REGISTER]: { email: "owner@example.test", password: "violet harbour lantern" }, [RESEND]: { email: "owner@example.test" }, [CONFIRM]: LINK };
const failing = (error: ConfirmationError | Error): IdentityModule => {
  const answer = () => (error instanceof Error ? Promise.reject(error) : Promise.resolve({ ok: false as const, error }));
  return { ...fakeIdentity().identity, authentication: { register: answer as never, login: answer as never }, emails: { resendVerification: answer as never, confirmVerification: answer } };
};

describe.each(Object.entries(VALID))("%s", (path, body) => {
  it("success", async () => {
    const { port } = await start(fakeIdentity().identity);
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
    const { port } = await start(failing(error));
    const answer = await post(port, path, body);
    expect(answer.status).toBe(status);
    expectDocumented(path, answer);
  });
  it("400, 413 and 415 of the adapter", async () => {
    const { port } = await start(fakeIdentity().identity);
    const answers = [await post(port, path, {}), await post(port, path, { more: 1 }), await post(port, path, "{"), await post(port, path, { more: "x".repeat(20_000) }), await send(port, path, { chunks: ["{}"] })];
    expect(answers.map(({ status }) => status)).toEqual([400, 400, 400, 413, 415]);
    for (const answer of answers) expectDocumented(path, answer);
  });
});

it("the adapter and the schema accept the same bodies", async () => {
  const email = "owner@example.test";
  const password = "violet harbour lantern";
  const values: Record<string, unknown[]> = {
    verificationAction: [undefined, "CONFIRM_EXISTING_CREDENTIAL", "RESTART_REGISTRATION", "OTHER"], proofToken: [undefined, "p", ""], email: [undefined, email, 1],
    code: [undefined, "123456"], password: [undefined, password, ""], newPassword: [undefined, password], extra: [undefined, 1],
  };
  const combine = (names: string[]): Record<string, unknown>[] => names.reduce<Record<string, unknown>[]>((all, name) => all.flatMap((body) => (values[name] ?? []).map((value) => (value === undefined ? body : { ...body, [name]: value }))), [{}]);
  const { identity, confirm } = fakeIdentity();
  const { port } = await start(identity);
  let accepted = 0;
  for (const [path, bodies] of [[CONFIRM, combine(Object.keys(values))], [REGISTER, combine(["email", "password", "extra"])], [RESEND, combine(["email", "password", "extra"])]] as const) {
    const validate = schema(operation(path).requestBody.content["application/json"]?.schema.$ref ?? "");
    for (let at = 0; at < bodies.length; at += 50) {
      await Promise.all(bodies.slice(at, at + 50).map(async (body) => {
        const { status } = await post(port, path, body);
        expect(status < 300, JSON.stringify(body)).toBe(validate(body));
        if (status < 300) accepted++;
      }));
    }
  }
  expect(confirm).toHaveBeenCalledTimes(4);
  expect(accepted).toBe(6);
});

it("serves no route that the file does not describe, and no other one yet", async () => {
  const { identity, register, resend, confirm } = fakeIdentity();
  const { port } = await start(identity);
  const open: string[] = [];
  for (const [path, methods] of Object.entries(document.paths)) {
    for (const method of Object.keys(methods)) {
      const full = `/api/v1/identity${path.replaceAll(/\{\w+\}/g, "6f1c1c1e-7a52-4d0e-9d1b-0d9a4c2f5b11")}`;
      const answer = await send(port, full, { method: method.toUpperCase(), headers: { "content-type": "application/json" }, chunks: method === "get" ? [] : ["{}"] });
      if (answer.status !== 404) open.push(full);
      else expect(answer.json["code"]).toBe("RESOURCE_NOT_FOUND");
    }
  }
  expect(open.sort()).toEqual([CONFIRM, REGISTER, RESEND].sort());
  for (const call of [register, resend, confirm]) expect(call).not.toHaveBeenCalled();
});
