import { createHash, randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { IdentityUnavailableError, type IdentityModule, type RefreshedCredentials, type RequestContext } from "@kernovale/identity-core";
import { readBffCookie, setBffCookie, type BffSessions } from "@kernovale/identity-nestjs";

interface Stored { readonly accessToken: string; readonly refreshToken: string; readonly accessEndsAt: number; readonly sessionEndsAt: number }
const toStored = (credentials: RefreshedCredentials): Stored => ({
  accessToken: credentials.accessToken, refreshToken: credentials.refreshToken,
  accessEndsAt: Date.now() + credentials.accessTokenExpiresInSeconds * 1000, sessionEndsAt: Date.now() + credentials.absoluteExpiresInSeconds * 1000,
});
/** Long enough for a request that is on its way. */
const MARGIN_MS = 30_000;

/**
 * For one process, and only until it stops. A real product keeps these rows in its own database: the hash of the cookie as key,
 * the tokens encrypted, and a row lock (`SELECT ... FOR UPDATE`) where this class uses `#alone`.
 */
export class MemoryBffSessions implements BffSessions {
  readonly #identity: IdentityModule;
  readonly #stored = new Map<string, Stored>();
  readonly #last = new Map<string, Promise<unknown>>();
  constructor(identity: IdentityModule) { this.#identity = identity; }

  async accessToken(request: IncomingMessage, context: RequestContext): Promise<string | undefined> {
    const key = keyOf(request);
    return key && this.#alone(key, async () => {
      const stored = this.#find(key);
      if (!stored) return undefined;
      // In the last minutes a new token would end no later than this one.
      if (stored.accessEndsAt > Date.now() + MARGIN_MS || stored.accessEndsAt >= stored.sessionEndsAt - 1000) return stored.accessToken;
      return this.#refresh(key, stored, context);
    });
  }

  store(response: ServerResponse, credentials: RefreshedCredentials): Promise<void> {
    for (const [key, { sessionEndsAt }] of this.#stored) if (sessionEndsAt <= Date.now()) this.#stored.delete(key);
    const secret = randomBytes(32).toString("base64url");
    this.#stored.set(hash(secret), toStored(credentials));
    setBffCookie(response, secret, credentials.absoluteExpiresInSeconds);
    return Promise.resolve();
  }

  async forget(request: IncomingMessage, revoke: (refreshToken: string) => Promise<void>): Promise<void> {
    const key = keyOf(request);
    if (key) await this.#alone(key, async () => {
      const stored = this.#find(key);
      if (!stored) return;
      await revoke(stored.refreshToken);
      this.#stored.delete(key);
    });
  }

  async #refresh(key: string, { refreshToken }: Stored, context: RequestContext): Promise<string | undefined> {
    try {
      const result = await this.#identity.sessions.refresh({ refreshToken }, context);
      if (result.ok) {
        this.#stored.set(key, toStored(result.value));
        return result.value.accessToken;
      }
      if (result.error.code === "SESSION_INVALID") {
        this.#stored.delete(key);
        return undefined;
      }
    } catch (error) {
      // The token may be used up. Trying it again would look like a theft, so the user signs in again.
      if (!(error instanceof IdentityUnavailableError) || error.reason === "OUTCOME_UNKNOWN") this.#stored.delete(key);
      throw error;
    }
    throw new Error("too many refreshes");
  }

  #find(key: string): Stored | undefined {
    const stored = this.#stored.get(key);
    return stored && stored.sessionEndsAt > Date.now() ? stored : undefined;
  }

  /** One after the other for each session. */
  async #alone<T>(key: string, work: () => Promise<T>): Promise<T> {
    const turn = (this.#last.get(key) ?? Promise.resolve()).then(work);
    const settled = turn.catch(() => undefined);
    this.#last.set(key, settled);
    try {
      return await turn;
    } finally {
      if (this.#last.get(key) === settled) this.#last.delete(key);
    }
  }
}

const hash = (secret: string) => createHash("sha256").update(secret).digest("hex");
function keyOf(request: IncomingMessage): string | undefined {
  const secret = readBffCookie(request);
  return secret === undefined ? undefined : hash(secret);
}
