// The BffSessions of the example, which Hosts take as their pattern. Core is replaced.
import { IncomingMessage, type ServerResponse } from "node:http";
import { Socket } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryBffSessions } from "../../examples/nestjs-api/src/bff-sessions.js";
import { IdentityUnavailableError } from "../../packages/identity-core/dist/index.js";
import { CREDENTIALS, fakeIdentity, NEXT } from "../../packages/identity-nestjs/test/support.js";

const CONTEXT = { ipAddress: "203.0.113.1" };
const requestWith = (cookie?: string) => Object.assign(new IncomingMessage(new Socket()), { headers: { ...(cookie !== undefined && { cookie }) } });
const NOBODY = requestWith();
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); });
afterEach(() => { vi.useRealTimers(); });

async function signedIn() {
  const { identity, sessions: { refresh } } = fakeIdentity();
  const store = new MemoryBffSessions(identity);
  let cookies: string[] = [];
  const response = { getHeader: () => undefined, setHeader: (_: string, value: string[]) => { cookies = value; } } as unknown as ServerResponse;
  await store.store(response, CREDENTIALS);
  const request = requestWith(cookies[0]?.split(";")[0]);
  const after = (seconds: number) => { vi.setSystemTime(Date.now() + seconds * 1000); };
  return { store, refresh, request, after, token: () => store.accessToken(request, CONTEXT) };
}

it("gives the stored token, and nothing to a browser without the cookie", async () => {
  const { store, refresh, token, after } = await signedIn();
  after(269);
  expect(await token()).toBe(CREDENTIALS.accessToken);
  expect(await store.accessToken(NOBODY, CONTEXT)).toBeUndefined();
  expect(refresh).not.toHaveBeenCalled();
});

it("refreshes once for all requests that wait, with the address of the client", async () => {
  const { refresh, token, after } = await signedIn();
  after(271);
  expect(await Promise.all([token(), token(), token()])).toEqual(Array(3).fill(NEXT.accessToken));
  expect(refresh.mock.calls).toEqual([[{ refreshToken: CREDENTIALS.refreshToken }, CONTEXT]]);
});

it("does not refresh for a token that could not last longer, and forgets at the absolute deadline", async () => {
  const { store, refresh, request, after } = await signedIn();
  refresh.mockResolvedValue({ ok: true, value: { ...NEXT, accessTokenExpiresInSeconds: 20, absoluteExpiresInSeconds: 20 } });
  after(290);
  for (let i = 0; i < 3; i++) expect(await store.accessToken(request, CONTEXT)).toBe(NEXT.accessToken);
  expect(refresh).toHaveBeenCalledOnce();
  after(20);
  expect(await store.accessToken(request, CONTEXT)).toBeUndefined();
});

describe("after a refresh that failed", () => {
  it.each(["DATABASE_UNAVAILABLE", "CONTENTION"] as const)("%s: tries the same token again", async (reason) => {
    const { refresh, token, after } = await signedIn();
    after(290);
    refresh.mockRejectedValueOnce(new IdentityUnavailableError(reason));
    await expect(token()).rejects.toMatchObject({ reason });
    expect(await token()).toBe(NEXT.accessToken);
  });
  it.each([["OUTCOME_UNKNOWN", new IdentityUnavailableError("OUTCOME_UNKNOWN")], ["another error", new TypeError("x")]])("%s: never uses the token again", async (_, error) => {
    const { refresh, token, after } = await signedIn();
    after(290);
    refresh.mockRejectedValueOnce(error);
    await expect(token()).rejects.toBe(error);
    expect(await token()).toBeUndefined();
    expect(refresh).toHaveBeenCalledOnce();
  });
  it("SESSION_INVALID forgets, a limit does not", async () => {
    const { refresh, token, after } = await signedIn();
    after(290);
    refresh.mockResolvedValueOnce({ ok: false, error: { code: "RATE_LIMIT_EXCEEDED", retryAfterSeconds: 1 } });
    await expect(token()).rejects.toThrow("too many");
    refresh.mockResolvedValueOnce({ ok: false, error: { code: "SESSION_INVALID" } });
    expect([await token(), await token()]).toEqual([undefined, undefined]);
    expect(refresh).toHaveBeenCalledTimes(2);
  });
});

it("a logout waits for the refresh and revokes the token that counts, and keeps it when that fails", async () => {
  const { store, request, token, after } = await signedIn();
  after(290);
  const revoke = vi.fn<(refreshToken: string) => Promise<void>>().mockRejectedValueOnce(new Error("away"));
  const results = await Promise.allSettled([token(), store.forget(request, revoke)]);
  expect(results.map(({ status }) => status)).toEqual(["fulfilled", "rejected"]);
  expect(revoke.mock.calls).toEqual([[NEXT.refreshToken]]);
  expect(await token()).toBe(NEXT.accessToken);
  revoke.mockResolvedValue();
  await store.forget(request, revoke);
  expect(await token()).toBeUndefined();
  await store.forget(request, revoke);
  expect(revoke).toHaveBeenCalledTimes(2);
});
