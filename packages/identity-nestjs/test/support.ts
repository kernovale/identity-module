import "reflect-metadata";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import type { AddressInfo, Server } from "node:net";
import { Module, type INestApplication, type ModuleMetadata } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { checkConfiguration, type IdentityConfigurationInput, type IdentityModule } from "@kernovale/identity-core";
import { vi } from "vitest";
import { IdentityNestModule, useIdentityHttp, type IdentityHttpEvent, type IdentityHttpOptions } from "../src/index.js";

export const BASE = "/api/v1/identity";
export const REGISTER = `${BASE}/auth/register`;
export const RESEND = `${BASE}/auth/email-verification/resend`;
export const CONFIRM = `${BASE}/auth/email-verification/confirm`;
export const LINK_MODE: IdentityConfigurationInput = { verification: { confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: "none" };
export const OK = { ok: true, value: undefined } as const;

/** Core is replaced, so that these tests show what the adapter itself does. */
export function fakeIdentity(input: Partial<IdentityConfigurationInput> = {}) {
  const register = vi.fn<IdentityModule["authentication"]["register"]>(() => Promise.resolve(OK));
  const resend = vi.fn<IdentityModule["emails"]["resendVerification"]>(() => Promise.resolve(OK));
  const confirm = vi.fn<IdentityModule["emails"]["confirmVerification"]>(() => Promise.resolve(OK));
  // No route calls it before M3.4.
  const login = vi.fn<IdentityModule["authentication"]["login"]>(() => Promise.reject(new Error("not expected")));
  const never = () => Promise.reject(new Error("not expected"));
  const sessions: IdentityModule["sessions"] = { authenticate: never, refresh: never, logout: never, endReplaced: never, current: never, list: never, recordActivity: never };
  const identity: IdentityModule = { sessions, authentication: { register, login }, emails: { resendVerification: resend, confirmVerification: confirm }, configuration: checkConfiguration({ ...LINK_MODE, ...input }), fingerprint: "test" };
  return { identity, register, resend, confirm };
}

export interface Answer { readonly status: number; readonly headers: IncomingHttpHeaders; readonly text: string; readonly json: Record<string, unknown> }
export interface Sent { readonly method?: string; readonly headers?: Record<string, string | string[]>; readonly chunks?: readonly (string | Buffer)[] }

/** Node's own client: unlike fetch it sends any header and any path as written. */
export const send = (port: number, path: string, { method = "POST", headers = {}, chunks = [] }: Sent = {}): Promise<Answer> => new Promise((done, fail) => {
  const request = httpRequest({ host: "127.0.0.1", port, path, method, headers, agent: false }, (response) => {
    let text = "";
    response.setEncoding("utf8").on("data", (data: string) => { text += data; }).on("end", () => {
      const isJson = text !== "" && /json/.test(response.headers["content-type"] ?? "");
      done({ status: response.statusCode ?? 0, headers: response.headers, text, json: isJson ? JSON.parse(text) as Record<string, unknown> : {} });
    });
  }).on("error", fail);
  for (const chunk of chunks) request.write(chunk);
  request.end();
});
export const post = (port: number, path: string, body: unknown, headers: Record<string, string | string[]> = {}): Promise<Answer> =>
  send(port, path, { headers: { "content-type": "application/json", ...headers }, chunks: [typeof body === "string" ? body : JSON.stringify(body)] });

export interface Options {
  readonly path?: string;
  readonly host?: ModuleMetadata;
  /** Before `useIdentityHttp`, and after it. */
  readonly before?: (app: INestApplication) => void;
  readonly after?: (app: INestApplication) => void;
  readonly install?: boolean;
  readonly observe?: IdentityHttpOptions["observe"];
}
export const running: INestApplication[] = [];
export async function start(identity: IdentityModule, { path, host = {}, before, after, install = true, observe }: Options = {}) {
  const events: IdentityHttpEvent[] = [];
  class Host {}
  Module({ ...host, imports: [IdentityNestModule.register({ identity, observe: observe ?? ((event) => { events.push(event); }), ...(path !== undefined && { path }) }), ...host.imports ?? []] })(Host);
  const app = await NestFactory.create(Host, { logger: false, abortOnError: false });
  running.push(app);
  before?.(app);
  if (install) useIdentityHttp(app);
  after?.(app);
  await app.listen(0, "127.0.0.1");
  const { port } = (app.getHttpServer() as Server).address() as AddressInfo;
  return { app, port, events };
}
export const closeAll = async () => { for (const app of running.splice(0)) await app.close(); };
