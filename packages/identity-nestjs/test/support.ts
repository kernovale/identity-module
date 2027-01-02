import "reflect-metadata";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import type { AddressInfo, Server } from "node:net";
import { Controller, Get, HttpCode, Module, Post, type INestApplication, type ModuleMetadata } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { checkConfiguration, type IdentityConfigurationInput, type IdentityModule, type SessionCredentials, type VerifiedPrincipal } from "@kernovale/identity-core";
import { vi } from "vitest";
import { Authenticated, IdentityNestModule, MeaningfulActivity, readBffCookie, setBffCookie, useIdentityHttp, type BffSessions, type IdentityHttpEvent, type IdentityHttpOptions, type IdentityTransport, type TransportProfile } from "../src/index.js";

export const BASE = "/api/v1/identity";
export const REGISTER = `${BASE}/auth/register`;
export const RESEND = `${BASE}/auth/email-verification/resend`;
export const CONFIRM = `${BASE}/auth/email-verification/confirm`;
export const LOGIN = `${BASE}/auth/login`;
export const REFRESH = `${BASE}/sessions/refresh`;
export const LOGOUT = `${BASE}/sessions/logout`;
export const CURRENT = `${BASE}/sessions/current`;
export const SESSIONS = `${BASE}/sessions`;
/** The page of the product, and what its requests need. */
export const PAGE = "https://app.example.test";
export const FROM_PAGE = { origin: PAGE, "x-identity-csrf": "1" };
export const LINK_MODE: IdentityConfigurationInput = { verification: { confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: "none" };
export const OK = { ok: true, value: undefined } as const;

const secret = (letter: string) => letter.repeat(43);
export const CREDENTIALS: SessionCredentials = { sessionId: "6f1c1c1e-7a52-4d0e-9d1b-0d9a4c2f5b11", accessToken: `${secret("a")}.b.c`, accessTokenExpiresInSeconds: 300, refreshToken: secret("r"), deviceToken: secret("d"), absoluteExpiresAt: new Date("2027-01-02T12:00:00Z"), absoluteExpiresInSeconds: 86_400 };
/** After a refresh. */
export const NEXT = { sessionId: CREDENTIALS.sessionId, accessToken: `${secret("x")}.b.c`, accessTokenExpiresInSeconds: 299, refreshToken: secret("n"), absoluteExpiresAt: CREDENTIALS.absoluteExpiresAt, absoluteExpiresInSeconds: 80_000 };
export const PRINCIPAL = { accountId: "0b8f8a51-38a1-4c8e-9a0b-4a4a5a0c7a10", sessionId: CREDENTIALS.sessionId } as VerifiedPrincipal;
const time = new Date("2027-01-01T12:00:00Z");
export const SUMMARY = { sessionId: CREDENTIALS.sessionId, current: true, deviceName: null, createdAt: time, lastActivityAt: time, idleExpiresAt: time, absoluteExpiresAt: time };
export const BEARER = { authorization: `Bearer ${CREDENTIALS.accessToken}` };

/** The simplest Host that keeps the contract. */
export class FakeBff implements BffSessions {
  readonly stored = new Map<string, { accessToken: string; refreshToken: string }>();
  readonly contexts: unknown[] = [];
  #count = 0;
  accessToken: BffSessions["accessToken"] = (request, context) => { this.contexts.push(context); return Promise.resolve(this.stored.get(readBffCookie(request) ?? "")?.accessToken); };
  store: BffSessions["store"] = (response, { accessToken, refreshToken, ...rest }) => {
    if ("deviceToken" in rest) throw new Error("the Host has no use for it");
    const key = `secret-${String(++this.#count)}`;
    this.stored.set(key, { accessToken, refreshToken });
    setBffCookie(response, key, rest.absoluteExpiresInSeconds);
    return Promise.resolve();
  };
  forget: BffSessions["forget"] = async (request, revoke) => {
    const key = readBffCookie(request) ?? "";
    const found = this.stored.get(key);
    if (!found) return;
    await revoke(found.refreshToken);
    this.stored.delete(key);
  };
}
export const transportOf = (profile: TransportProfile, bff: BffSessions = new FakeBff()): IdentityTransport =>
  profile === "NATIVE_TOKEN" ? { profile } : profile === "WEB_BFF" ? { profile, allowedOrigins: [PAGE], sessions: bff } : { profile, allowedOrigins: [PAGE] };
/** `name=value` of every cookie that an answer sets. */
export const cookiesOf = ({ headers }: Answer): string[] => (headers["set-cookie"] ?? []).map((cookie) => cookie.split(";")[0] ?? "");

/** Core is replaced, so that these tests show what the adapter itself does. */
export function fakeIdentity(input: Partial<IdentityConfigurationInput> = {}) {
  const register = vi.fn<IdentityModule["authentication"]["register"]>(() => Promise.resolve(OK));
  const resend = vi.fn<IdentityModule["emails"]["resendVerification"]>(() => Promise.resolve(OK));
  const confirm = vi.fn<IdentityModule["emails"]["confirmVerification"]>(() => Promise.resolve(OK));
  const login = vi.fn<IdentityModule["authentication"]["login"]>(() => Promise.resolve({ ok: true, value: { kind: "AUTHENTICATED", session: CREDENTIALS } }));
  const sessions = {
    authenticate: vi.fn<IdentityModule["sessions"]["authenticate"]>((token) => Promise.resolve(token === CREDENTIALS.accessToken ? { ok: true, value: PRINCIPAL } : { ok: false, error: { code: "SESSION_INVALID" } })),
    refresh: vi.fn<IdentityModule["sessions"]["refresh"]>(() => Promise.resolve({ ok: true, value: NEXT })),
    logout: vi.fn<IdentityModule["sessions"]["logout"]>(() => Promise.resolve(OK)),
    endReplaced: vi.fn<IdentityModule["sessions"]["endReplaced"]>(() => Promise.resolve()),
    endUndelivered: vi.fn<IdentityModule["sessions"]["endUndelivered"]>(() => Promise.resolve()),
    current: vi.fn<IdentityModule["sessions"]["current"]>(() => Promise.resolve({ ok: true, value: SUMMARY })),
    list: vi.fn<IdentityModule["sessions"]["list"]>(() => Promise.resolve({ ok: true, value: { items: [SUMMARY], nextCursor: null } })),
    recordActivity: vi.fn<IdentityModule["sessions"]["recordActivity"]>(() => Promise.resolve(true)),
  };
  const countCsrfRejection = vi.fn<IdentityModule["audit"]["countCsrfRejection"]>();
  const identity: IdentityModule = { sessions, audit: { countCsrfRejection }, authentication: { register, login }, emails: { resendVerification: resend, confirmVerification: confirm }, configuration: checkConfiguration({ ...LINK_MODE, ...input }), fingerprint: "test" };
  return { identity, register, resend, confirm, login, sessions, countCsrfRejection };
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
  /** BROWSER_COOKIE by default. */
  readonly transport?: IdentityTransport;
  readonly path?: string;
  readonly host?: ModuleMetadata;
  /** Before `useIdentityHttp`, and after it. */
  readonly before?: (app: INestApplication) => void;
  readonly after?: (app: INestApplication) => void;
  readonly install?: boolean;
  readonly observe?: IdentityHttpOptions["observe"];
}
export const running: INestApplication[] = [];
export async function start(identity: IdentityModule, { path, transport = transportOf("BROWSER_COOKIE"), host = {}, before, after, install = true, observe }: Options = {}) {
  const events: IdentityHttpEvent[] = [];
  class Host {}
  Module({ ...host, imports: [IdentityNestModule.register({ identity, transport, observe: observe ?? ((event) => { events.push(event); }), ...(path !== undefined && { path }) }), ...host.imports ?? []] })(Host);
  const app = await NestFactory.create(Host, { logger: false, abortOnError: false });
  running.push(app);
  before?.(app);
  if (install) useIdentityHttp(app);
  after?.(app);
  await app.listen(0, "127.0.0.1");
  const { port } = (app.getHttpServer() as Server).address() as AddressInfo;
  return { app, port, events };
}
/** Two protected routes of a product, which count how often they did their work. */
@Controller("product")
export class Product {
  static handled = 0;
  @Authenticated() @Get() read() { Product.handled++; return {}; }
  @Authenticated() @MeaningfulActivity() @Post() @HttpCode(200) change() { Product.handled++; return {}; }
}
export const closeAll = async () => { for (const app of running.splice(0)) await app.close(); };
