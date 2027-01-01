// In-memory ports. They show what the use cases do, not how PostgreSQL behaves; identity-prisma tests locks and races.
import { createHash, createHmac, randomBytes, randomInt, randomUUID, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import {
  createIdentity, EmailClaimConflictError, type AccountState, type DefaultRole, type IdentityConfigurationInput, type IdentityPorts,
  type MailContent, type OperationalEvent, type SealedMessage, type SecurityEvent, type SlidingDecision, type StartupCheck, type Transaction, type VerificationProof,
} from "../src/index.js";

export const WORDS = ["Kernovale"];
export const PASSWORD = "correct horse battery";
export const OTHER = "a different long phrase";
export const context = { ipAddress: "192.0.2.1", traceId: "trace" };
export const linkMode: IdentityConfigurationInput = {
  productWords: WORDS, trustedProxies: "none", verification: { confirmationPage: "https://app.example.test/verify" } };
export const codeMode: IdentityConfigurationInput = { productWords: WORDS, trustedProxies: "none", verification: { mode: "OTP" } };

interface ProofRow extends VerificationProof { attempts: number; consumedAt: Date | null; invalidatedAt: Date | null }
interface MessageRow { readonly sealed: SealedMessage; readonly content: MailContent; cancelled: boolean }
type AccountRow = { -readonly [K in keyof AccountState]: AccountState[K] };
export class State {
  accounts: AccountRow[] = [];
  /** Accounts whose claim still exists. */
  claims = new Map<string, string>();
  credentials = new Map<string, string>();
  proofs: ProofRow[] = [];
  messages: MessageRow[] = [];
  events: SecurityEvent[] = [];
  assigned = new Map<string, string>();
  role: DefaultRole | undefined = { roleId: "role-1", retired: false, markedAsDefault: true, hasIdentityPermission: false };
}

export class World {
  state = new State();
  now = new Date("2027-01-01T00:00:00Z");
  readonly observed: OperationalEvent[] = [];
  readonly limitCalls: { scope: string; allowed: boolean }[] = [];
  readonly hashed: string[] = [];
  readonly blocked = new Set<string>();
  readonly checks: StartupCheck[] = [];
  keyIds = ["outbox-1", "limit-1"];
  /** Runs before the numbered transaction, counted from 1 since the last reset. */
  before: Record<number, () => void | Promise<void>> = {};
  transactions = 0;
  hashing: () => void = () => undefined;
  sealing: () => void = () => undefined;
  delay: (milliseconds: number) => Promise<void> = () => Promise.resolve();
  recording: (event: SecurityEvent) => void = () => undefined;
  #last: Promise<void> = Promise.resolve();
  #entries = new Map<string, { readonly at: Date; readonly entry: string }[]>();
  #contents = new WeakMap<SealedMessage, MailContent>();

  advance(seconds: number): void { this.now = new Date(this.now.getTime() + seconds * 1000); }
  /** The next calls count transactions from 1 again. */
  interrupt(before: World["before"]): void { this.before = before; this.transactions = 0; }

  /** Messages a worker would send now. */
  get mail(): MailContent[] { return this.state.messages.filter((m) => !m.cancelled && m.content.type !== "DISCARDED").map((m) => m.content); }
  get lastMail(): MailContent {
    const last = this.mail.at(-1);
    if (!last) throw new Error("no mail");
    return last;
  }
  get proofToken(): string {
    const mail = this.lastMail;
    if (!("link" in mail)) throw new Error("no link");
    return new URL(mail.link).hash.slice("#proof=".length);
  }
  get code(): string {
    const mail = this.lastMail;
    if (!("code" in mail)) throw new Error("no code");
    return mail.code;
  }
  get wrongCode(): string { return this.code === "000000" ? "000001" : "000000"; }
  only(): AccountState {
    const [account] = this.state.accounts;
    if (!account || this.state.accounts.length !== 1) throw new Error("expected one account");
    return account;
  }

  #tx(): Transaction {
    const s = this.state;
    const lock = (id: string | undefined) => Promise.resolve(s.accounts.find((a) => a.accountId === id));
    const open = (id: string) => s.proofs.find((p) => p.accountId === id && p.consumedAt === null && p.invalidatedAt === null);
    const change = (id: string, values: Partial<AccountRow>) => Object.assign(s.accounts.find((a) => a.accountId === id) ?? {}, values);
    return {
      now: () => Promise.resolve(this.now),
      accounts: {
        findByEmail: (email) => lock(s.claims.get(email)),
        lockByEmail: (email) => lock(s.claims.get(email)),
        lock,
        createPending: ({ accountId, email, passwordHash, pendingUntil }) => {
          if (s.claims.has(email.normalized)) return Promise.reject(new EmailClaimConflictError());
          s.accounts.push({ accountId, status: "PENDING_VERIFICATION", securityVersion: 1, email: { original: email.original, normalized: email.normalized }, pendingUntil });
          s.claims.set(email.normalized, accountId);
          s.credentials.set(accountId, passwordHash);
          return Promise.resolve();
        },
        releasePending: (id) => {
          change(id, { status: "DELETED", pendingUntil: null });
          for (const [email, holder] of s.claims) if (holder === id) s.claims.delete(email);
          s.credentials.delete(id);
          return Promise.resolve();
        },
        activate: (id) => { change(id, { status: "ACTIVE", pendingUntil: null }); return Promise.resolve(); },
      },
      credentials: {
        find: (id) => Promise.resolve(s.credentials.get(id)),
        replace: (id, hash) => { s.credentials.set(id, hash); return Promise.resolve(); },
      },
      proofs: {
        findAccountByLink: (digest) => Promise.resolve(s.proofs.find((p) => Buffer.from(p.digest).equals(digest))?.accountId),
        findOpen: (id) => Promise.resolve(open(id)),
        issue: (proof) => {
          if (open(proof.accountId)) throw new Error("a second open proof");
          s.proofs.push({ ...proof, attempts: 0, consumedAt: null, invalidatedAt: null });
          return Promise.resolve();
        },
        invalidateOpen: (id, now) => {
          const proof = open(id);
          if (proof) proof.invalidatedAt = now;
          return Promise.resolve(proof?.proofId);
        },
        consume: (id, now) => { for (const p of s.proofs) if (p.proofId === id) p.consumedAt = now; return Promise.resolve(); },
        addAttempt: (id) => { for (const p of s.proofs) if (p.proofId === id) p.attempts++; return Promise.resolve(); },
        giveBackAttempt: (id) => {
          for (const p of s.proofs) if (p.proofId === id && !p.consumedAt && !p.invalidatedAt && p.attempts > 0) p.attempts--;
          return Promise.resolve();
        },
      },
      messages: {
        enqueue: (sealed) => {
          const content = this.#contents.get(sealed);
          if (!content) throw new Error("not sealed here");
          s.messages.push({ sealed, content, cancelled: false });
          return Promise.resolve();
        },
        cancel: (id) => { for (const m of s.messages) if (m.sealed.correlationId === id) m.cancelled = true; return Promise.resolve(); },
      },
      roles: {
        find: (code) => Promise.resolve(code === "MEMBER" ? s.role : undefined),
        assign: (id, role) => { s.assigned.set(id, role); return Promise.resolve(); },
      },
      events: { append: (event) => { this.recording(event); s.events.push(event); return Promise.resolve(); } },
    };
  }

  #take(scope: string, identifier: Uint8Array, limit: number, windowSeconds: number, intervalSeconds: number): Promise<SlidingDecision> {
    const key = `${scope}:${Buffer.from(identifier).toString("hex")}`;
    const recent = (this.#entries.get(key) ?? []).filter(({ at }) => at.getTime() > this.now.getTime() - windowSeconds * 1000);
    const last = recent.at(-1)?.at;
    const entry = randomUUID();
    const allowed = recent.length < limit && (!last || this.now.getTime() - last.getTime() >= intervalSeconds * 1000);
    this.#entries.set(key, allowed ? [...recent, { at: this.now, entry }] : recent);
    this.limitCalls.push({ scope, allowed });
    return Promise.resolve({ allowed, now: this.now, retryAfterSeconds: allowed ? 0 : 30, entry: allowed ? entry : "" });
  }

  readonly ports: IdentityPorts = {
    runtime: { uuid: () => randomUUID(), sha256: (text) => createHash("sha256").update(text).digest("hex"), delay: (milliseconds) => this.delay(milliseconds) },
    addresses: {
      domainToAscii: (domain) => domainToASCII(domain) || undefined,
      // Good enough for the full IPv6 addresses used here.
      clientNetwork: (ip) => (isIP(ip) === 6 ? ip.split(":").slice(0, 4).join(":") : isIP(ip) === 4 ? ip : undefined),
    },
    hasher: {
      hash: (password) => { this.hashing(); this.hashed.push(password); return Promise.resolve(`${randomUUID()}|${password}`); },
      verify: (hash, password) => { this.hashing(); return Promise.resolve(hash.slice(37) === password); },
    },
    blocklist: { contains: (password) => this.blocked.has(password) },
    proofs: {
      issueLink: () => {
        const secret = randomBytes(32).toString("base64url");
        return { secret, digest: createHash("sha256").update(secret).digest(), keyId: null };
      },
      issueCode: (id) => {
        const secret = String(randomInt(1_000_000)).padStart(6, "0");
        return { secret, digest: createHmac("sha256", "test").update(id + secret).digest(), keyId: "code-1" };
      },
      linkDigest: (secret) => (secret.length === 43 ? createHash("sha256").update(secret).digest() : undefined),
      codeMatches: (stored, id, code) => timingSafeEqual(stored.digest, createHmac("sha256", "test").update(id + code).digest()),
    },
    pseudonyms: { digest: (scope, identifier) => createHmac("sha256", "limit").update(`${scope}:${identifier}`).digest() },
    sealer: { seal: (message, content) => {
      this.sealing();
      const sealed: SealedMessage = { ...message, type: content.type, ciphertext: new Uint8Array(8), keyId: "outbox-1", nonce: new Uint8Array(12), tag: new Uint8Array(16) };
      this.#contents.set(sealed, content);
      return sealed;
    } },
    unitOfWork: { run: async (work) => {
      await this.before[++this.transactions]?.();
      // One at a time, as the account lock does for requests about the same account.
      const previous = this.#last;
      let release = (): void => undefined;
      this.#last = new Promise((done) => { release = done; });
      await previous;
      const saved = structuredClone(Object.assign({}, this.state, { messages: [] }));
      const messages = this.state.messages.map((m) => ({ ...m }));
      try {
        return await work(this.#tx());
      } catch (error) {
        this.state = Object.assign(new State(), saved, { messages });
        throw error;
      } finally {
        release();
      }
    } },
    rateLimits: {
      takeFixed: (scope, id, { limit, windowSeconds }) => this.#take(scope, id, limit, windowSeconds, 0),
      takeSliding: (scope, id, { limit, windowSeconds, intervalSeconds }) => this.#take(scope, id, limit, windowSeconds, intervalSeconds),
      giveBackSliding: (scope, id, entry) => {
        const key = `${scope}:${Buffer.from(id).toString("hex")}`;
        this.#entries.set(key, (this.#entries.get(key) ?? []).filter((e) => e.entry !== entry));
        return Promise.resolve();
      },
    },
    checks: this.checks,
    keyIds: this.keyIds,
    observe: (event) => { this.observed.push(event); },
  };

  start(input: IdentityConfigurationInput = linkMode) { return createIdentity(input, () => ({ ...this.ports, keyIds: this.keyIds })); }
}
