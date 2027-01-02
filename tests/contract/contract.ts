// The OpenAPI file of each profile, and a check that an answer is described there.
import { readFileSync } from "node:fs";
import { Ajv2020, type ValidateFunction } from "ajv/dist/2020.js";
import { expect } from "vitest";
import { parse } from "yaml";
import type { TransportProfile } from "../../packages/identity-nestjs/src/index.js";
import type { Answer } from "../../packages/identity-nestjs/test/support.js";
import { fileOf } from "../../scripts/openapi-profiles.js";

interface Response { readonly $ref?: string; readonly headers?: Record<string, { $ref?: string }>; readonly content?: Record<string, { schema: { $ref: string } }> }
interface Operation {
  readonly operationId: string; readonly security: Record<string, unknown>[]; readonly parameters?: { $ref?: string }[];
  readonly requestBody?: { required: boolean; content: Record<string, { schema: { $ref: string } }> }; readonly responses: Record<string, Response>;
}
interface Document { readonly servers: { url: string }[]; readonly paths: Record<string, Record<string, Operation>>; readonly components: { schemas: Record<string, { properties?: Record<string, unknown> }>; responses: Record<string, Response>; securitySchemes: object } }
export const read = (file: URL) => parse(readFileSync(file, "utf8")) as Document;

const ajv = new Ajv2020({ strict: false, allErrors: true, formats: { email: /^[^@\s]+@[^@\s]+$/, uri: (text: string) => URL.canParse(text), password: true, "date-time": true, uuid: true } });

export function contractOf(profile: TransportProfile) {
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
