// Cost of signing and checking a token: ES256 (chosen), RS256 with 2048 and 3072 bits (before). One thread, warm.
import { generateKeyPairSync } from "node:crypto";
import { jwtVerify, SignJWT } from "jose";

const keys = {
  ES256: generateKeyPairSync("ec", { namedCurve: "P-256" }),
  "RS256-2048": generateKeyPairSync("rsa", { modulusLength: 2048 }),
  "RS256-3072": generateKeyPairSync("rsa", { modulusLength: 3072 }),
};
const ROUNDS = 2000;
const quantile = (values: number[], q: number) => (values.sort((a, b) => a - b)[Math.floor(q * (values.length - 1))] ?? NaN).toFixed(3);
const rows: Record<string, unknown>[] = [];
for (const [name, pair] of Object.entries(keys)) {
  const alg = name.slice(0, 5);
  const make = () => new SignJWT({ sid: crypto.randomUUID() }).setProtectedHeader({ alg, typ: "identity-access+jwt", kid: "k1" }).setSubject(crypto.randomUUID())
    .setIssuer("https://a.example.test").setAudience("product-a").setJti(crypto.randomUUID()).setIssuedAt().setExpirationTime("5m").sign(pair.privateKey);
  const token = await make();
  for (const [operation, run] of [["sign", make], ["verify", () => jwtVerify(token, pair.publicKey, { algorithms: [alg] })]] as const) {
    const times: number[] = [];
    for (let i = 0; i < ROUNDS + 500; i++) {
      const start = performance.now();
      await run();
      if (i >= 500) times.push(performance.now() - start);
    }
    rows.push({ key: name, operation, "p50 ms": quantile(times, 0.5), "p99 ms": quantile(times, 0.99), "token bytes": token.length });
  }
}
console.log(JSON.stringify({ node: process.version, platform: `${process.platform}-${process.arch}`, rounds: ROUNDS, rows }, null, 2));
