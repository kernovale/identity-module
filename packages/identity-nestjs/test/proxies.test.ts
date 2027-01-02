import type { IncomingMessage } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { createClientAddress } from "../src/proxies.js";
import { closeAll, fakeIdentity, post, REGISTER, start } from "./support.js";

afterEach(closeAll);
const from = (trusted: "none" | readonly string[], peer: string | undefined, forwarded?: string) =>
  createClientAddress(trusted)({ socket: { remoteAddress: peer }, headers: { "x-forwarded-for": forwarded } } as unknown as IncomingMessage);
const PROXIES = ["10.0.0.0/8", "2001:db8:1::/48", "192.0.2.7"];

describe("the address that the limits count", () => {
  it.each([
    ["no proxy is trusted", "none", "198.51.100.1", "203.0.113.9", "198.51.100.1"],
    ["the peer is not one of ours", PROXIES, "198.51.100.1", "203.0.113.9", "198.51.100.1"],
    ["one proxy", PROXIES, "10.1.1.1", "203.0.113.9", "203.0.113.9"],
    ["a single trusted address", PROXIES, "192.0.2.7", "203.0.113.9", "203.0.113.9"],
    ["the neighbour of a single trusted address", PROXIES, "192.0.2.8", "203.0.113.9", "192.0.2.8"],
    ["two proxies", PROXIES, "10.1.1.1", "203.0.113.9, 10.2.2.2", "203.0.113.9"],
    ["a client that invents addresses", PROXIES, "10.1.1.1", "1.1.1.1, 10.9.9.9, 203.0.113.9", "203.0.113.9"],
    ["a client that invents garbage", PROXIES, "10.1.1.1", "<x>, 203.0.113.9", "203.0.113.9"],
    ["only proxies", PROXIES, "10.1.1.1", "10.3.3.3, 10.2.2.2", "10.3.3.3"],
    ["no header", PROXIES, "10.1.1.1", undefined, "10.1.1.1"],
    ["an empty header", PROXIES, "10.1.1.1", "", "10.1.1.1"],
    ["garbage from the proxy", PROXIES, "10.1.1.1", "203.0.113.9, unknown", "10.1.1.1"],
    ["garbage behind a second proxy", PROXIES, "10.1.1.1", "203.0.113.9, unknown, 10.2.2.2", "10.2.2.2"],
    ["a zone in the header", PROXIES, "10.1.1.1", "fe80::1%en0", "10.1.1.1"],
    ["IPv6", PROXIES, "2001:db8:1::5", "2001:db8:ffff::9", "2001:db8:ffff::9"],
    ["IPv4 written as IPv6", PROXIES, "::ffff:10.1.1.1", "203.0.113.9", "203.0.113.9"],
    ["an untrusted IPv4 written as IPv6", PROXIES, "::ffff:198.51.100.1", "203.0.113.9", "::ffff:198.51.100.1"],
    ["a port", PROXIES, "10.1.1.1", "203.0.113.9:4711", "203.0.113.9"],
    ["IPv6 with a port", PROXIES, "10.1.1.1", "[2001:db8:ffff::9]:4711", "2001:db8:ffff::9"],
    ["a zone at the peer", ["fe80::/10"], "fe80::1%en0", "203.0.113.9", "203.0.113.9"],
    ["a client that is gone", PROXIES, undefined, "203.0.113.9", undefined],
  ] as const)("%s", (_, trusted, peer, forwarded, expected) => { expect(from(trusted, peer, forwarded)).toBe(expected); });

  it("over HTTP: a header counts only from a trusted proxy, also when it is sent twice", async () => {
    const plain = fakeIdentity();
    const proxied = fakeIdentity({ trustedProxies: ["127.0.0.1"] });
    for (const { identity } of [plain, proxied]) {
      const { port } = await start(identity);
      await post(port, REGISTER, { email: "a@b.test", password: "x" }, { "x-forwarded-for": ["1.1.1.1", "203.0.113.9"], "x-real-ip": "2.2.2.2", forwarded: "for=3.3.3.3" });
    }
    expect(plain.register.mock.calls[0]?.[1].ipAddress).toBe("127.0.0.1");
    expect(proxied.register.mock.calls[0]?.[1].ipAddress).toBe("203.0.113.9");
  });
});

describe("trusted proxies at startup", () => {
  it.each(["10.0.0.0/8", "127.0.0.1", "192.168.1.1/32", "::1", "fc00::/7", "2400:cb00::/32", "::1/128"])("accepts %s", (entry) => { expect(() => createClientAddress([entry])).not.toThrow(); });
  it.each([
    "0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "8.0.0.0/7", "2000::/3", "2600::/6", // hold a large part of the internet
    "::ffff:0:0/96", "::ffff:10.0.0.1", "::/16", "::ffff:0:0/80", "0::/8", // hold IPv4 clients
    "proxy.example.test", "loopback", "10.0.0.0/33", "::1/129", "10.0.0.0/", "10.0.0.0/8/8", "10.0.0", "10.0.0.0/-1", " 10.0.0.1", "10.0.0.1, 10.0.0.2", "fe80::1%en0", "01.2.3.4",
  ])("refuses %s, also next to a good entry", (entry) => { expect(() => createClientAddress(["10.0.0.0/8", entry])).toThrow("trustedProxies INVALID"); });
});
