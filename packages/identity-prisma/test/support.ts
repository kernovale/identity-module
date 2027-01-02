import { createHash, createHmac, randomBytes, randomInt, randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { createIdentity, type IdentityConfigurationInput, type IdentityModule, type IdentityPorts, type MailContent } from "@kernovale/identity-core";
import { SessionService } from "../../identity-core/dist/application/sessions.js";
import pg from "pg";
import { inject } from "vitest";
import { createPersistence, type IdentityPersistence } from "../src/index.js";
import { admin, query, urlFor, type Role } from "./server.js";

export const EMAIL = "Owner@example.test";
export const KEY = "OWNER@EXAMPLE.TEST";
export const PASSWORD = "correct horse battery";
export const HASH = "$argon2id$test";
export const DONE = { ok: true, value: undefined };
export const INVALID = { ok: false, error: { code: "INVALID_CHALLENGE" } };
export const FAILED = { ok: false, error: { code: "AUTHENTICATION_FAILED" } };
export const CONTEXT = { ipAddress: "192.0.2.1", traceId: "trace" };
export const server = inject("server");

export interface TestDatabase {
  readonly name: string;
  url(role: Role): string;
  query<T extends pg.QueryResultRow = Record<string, unknown>>(sql: string, values?: unknown[], role?: Role): Promise<T[]>;
  /** One API replica: its own pool. */
  replica(connectionString?: string, maxConnections?: number): IdentityPersistence;
  /** Ends the pools of this test. All test files together must fit into the 100 connections that PostgreSQL allows by default. */
  closeReplicas(): Promise<void>;
  /** Until this many connections wait for a lock. */
  waiting(count: number): Promise<void>;
  /** A separate connection inside an open transaction. */
  session(role?: Role): Promise<pg.Client>;
  /** Ends sessions that a test left open, with their locks. */
  endSessions(): Promise<void>;
  close(): Promise<void>;
}

export async function createDatabase(): Promise<TestDatabase> {
  const name = `${server.id}_${randomBytes(5).toString("hex")}`;
  for (let round = 1; ; round++) {
    try {
      await admin(`CREATE DATABASE ${name} TEMPLATE ${server.id}_template`);
      break;
    } catch (error) {
      // Another test file copies the template at this moment.
      if (round === 50) throw error;
      await sleep(50);
    }
  }
  const open: { close(): Promise<void> }[] = [];
  const sessions: pg.Client[] = [];
  const endSessions = async () => { for (const session of sessions.splice(0)) await session.end(); };
  const closeReplicas = async () => { await Promise.all(open.splice(0).map((item) => item.close())); };
  const url = (role: Role) => urlFor(server, role, name);
  const run: TestDatabase["query"] = (sql, values, role = "admin") => query(url(role), sql, values);
  return {
    name, url, query: run,
    replica(connectionString = url("runtime"), maxConnections = 10) {
      const persistence = createPersistence({ connectionString, maxConnections });
      open.push(persistence);
      return persistence;
    },
    async waiting(count) {
      for (let i = 0; i < 400; i++) {
        const [row] = await run<{ n: number }>("SELECT count(*)::integer AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'");
        if (row && row.n >= count) return;
        await sleep(10);
      }
      throw new Error(`fewer than ${String(count)} connections wait`);
    },
    async session(role = "admin") {
      const client = new pg.Client({ connectionString: url(role) });
      // The server ends some of these on purpose.
      client.on("error", () => undefined);
      await client.connect();
      await client.query("BEGIN");
      sessions.push(client);
      return client;
    },
    endSessions, closeReplicas,
    async close() {
      await endSessions();
      await closeReplicas();
      await admin(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    },
  };
}

export const linkMode: IdentityConfigurationInput = {
  verification: { mode: "LINK", confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: "none" };
export const codeMode: IdentityConfigurationInput = { ...linkMode, verification: { mode: "OTP" } };

/** Core with real persistence. Cryptography is replaced by something short, M2.4 brings the real one. */
export interface Api {
  readonly identity: IdentityModule;
  /** With the functions that are not public before M4. */
  readonly internal: SessionService;
  readonly ports: IdentityPorts;
  readonly mails: (MailContent & { readonly messageId: string })[];
  readonly observed: string[];
  /** Runs while a password is hashed or compared, which is outside any transaction. */
  hashing: () => Promise<void>;
  /** Runs before an access token is signed, which is the last step of a transaction. */
  signing: () => Promise<void>;
  sealing: () => void;
  secret(index?: number): string;
  register(email?: string, password?: string): ReturnType<IdentityModule["authentication"]["register"]>;
  resend(email?: string): ReturnType<IdentityModule["emails"]["resendVerification"]>;
  confirm(password?: string, token?: string): ReturnType<IdentityModule["emails"]["confirmVerification"]>;
  confirmCode(password?: string, code?: string, email?: string): ReturnType<IdentityModule["emails"]["confirmVerification"]>;
  restart(newPassword: string, token?: string): ReturnType<IdentityModule["emails"]["confirmVerification"]>;
  refresh(refreshToken: string): ReturnType<IdentityModule["sessions"]["refresh"]>;
  login(password?: string, deviceToken?: string, email?: string): ReturnType<IdentityModule["authentication"]["login"]>;
}
const sha = (text: string) => createHash("sha256").update(text).digest();

export async function createApi(persistence: IdentityPersistence, input: IdentityConfigurationInput = linkMode): Promise<Api> {
  const mails: Api["mails"] = [];
  const observed: string[] = [];
  const hash = (password: string) => `${HASH}$${sha(password).toString("hex")}`;
  const code = (proofId: string, value: string) => createHmac("sha256", "test key").update(`${proofId}:${value}`).digest();
  const ports: IdentityPorts = {
    runtime: { uuid: randomUUID, sha256: (text) => sha(text).toString("hex"), delay: () => Promise.resolve() },
    addresses: { domainToAscii: (domain) => domain.toLowerCase(), clientNetwork: (ip) => ip },
    hasher: {
      hash: async (password) => { await api.hashing(); return hash(password); },
      verify: async (stored, password) => { await api.hashing(); return stored.split("#")[0] === hash(password); },
      dummyHash: HASH,
      // A test adds this mark to a stored hash.
      isOutdated: (stored) => stored.endsWith("#old"),
    },
    blocklist: { contains: () => false },
    proofs: {
      issueLink: () => { const secret = randomBytes(32).toString("base64url"); return { secret, digest: sha(secret), keyId: null }; },
      issueCode: (proofId) => { const secret = String(randomInt(1_000_000)).padStart(6, "0"); return { secret, digest: code(proofId, secret), keyId: "c1" }; },
      linkDigest: (secret) => sha(secret),
      codeMatches: (stored, proofId, value) => code(proofId, value).equals(Buffer.from(stored.digest)),
    },
    tokens: {
      issue: () => { const secret = randomBytes(32).toString("base64url"); return { secret, digest: sha(secret) }; },
      digest: (secret) => (secret.length === 43 ? sha(secret) : undefined),
    },
    accessTokens: {
      // Not encrypted and not signed. identity-node tests the real ones.
      issue: async (subject, issuedAt, expiresAt) => {
        await api.signing();
        return Buffer.from(JSON.stringify({ accountId: subject.accountId, sessionId: subject.sessionId, issuedAt, expiresAt })).toString("base64url");
      },
      verify: (token) => {
        const claims = JSON.parse(Buffer.from(token, "base64url").toString()) as { accountId: string; sessionId: string; issuedAt: string; expiresAt: string };
        return Promise.resolve({ ...claims, issuedAt: new Date(claims.issuedAt), expiresAt: new Date(claims.expiresAt), keyUsableUntil: null });
      },
    },
    pseudonyms: { digest: (scope, identifier) => sha(`${scope}:${identifier}`) },
    sealer: {
      seal: (message, content) => {
        api.sealing();
        mails.push({ ...content, messageId: message.messageId });
        return { ...message, type: content.type, ciphertext: randomBytes(64), keyId: "k1", nonce: randomBytes(12), tag: randomBytes(16) };
      },
    },
    unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, sessionAccess: persistence.sessionAccess, refusals: persistence.refusals, checks: [persistence.check], keyIds: ["k1"],
    observe: (event) => { observed.push(event.code); },
  };
  const identity = await createIdentity(input, () => ports);
  const api: Api = {
    identity, ports, mails, observed,
    internal: new SessionService(ports, identity.configuration),
    hashing: () => Promise.resolve(),
    signing: () => Promise.resolve(),
    sealing: () => undefined,
    secret(index = -1) {
      const proofs = mails.flatMap((mail) => (mail.type !== "EMAIL_VERIFICATION" ? [] : "link" in mail ? [mail.link.split("#proof=")[1] ?? ""] : [mail.code]));
      return proofs.at(index) ?? "";
    },
    register: (email = EMAIL, password = PASSWORD) => identity.authentication.register({ email, password }, CONTEXT),
    resend: (email = EMAIL) => identity.emails.resendVerification({ email }, CONTEXT),
    confirm: (password = PASSWORD, proofToken = api.secret()) => identity.emails.confirmVerification({ action: "CONFIRM_EXISTING_CREDENTIAL", proofToken, password }, CONTEXT),
    confirmCode: (password = PASSWORD, value = api.secret(), email = EMAIL) => identity.emails.confirmVerification({ action: "CONFIRM_EXISTING_CREDENTIAL", email, code: value, password }, CONTEXT),
    restart: (newPassword, proofToken = api.secret()) => identity.emails.confirmVerification({ action: "RESTART_REGISTRATION", proofToken, newPassword }, CONTEXT),
    refresh: (refreshToken) => identity.sessions.refresh({ refreshToken }, CONTEXT),
    login: (password = PASSWORD, deviceToken, email = EMAIL) => identity.authentication.login({ email, password, ...(deviceToken !== undefined && { deviceToken }) }, CONTEXT),
  };
  return api;
}
/** Forgets all limits, so that a test about something else does not meet them. */
export const clearLimits = (db: TestDatabase) => db.query("TRUNCATE identity.rate_limit_buckets, identity.rate_limit_attempts");
export async function clear(db: TestDatabase): Promise<void> {
  await db.endSessions();
  await db.query("TRUNCATE identity.rejection_counts, identity.accounts, identity.security_events, identity.outbox_messages, identity.rate_limit_buckets, identity.rate_limit_attempts, identity.roles, identity.permissions CASCADE");
}
