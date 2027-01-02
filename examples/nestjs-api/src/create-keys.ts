// Prints new keys for .env. In production, create them once and put them into the secret store.
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { keyCheckValue, signingKeyCheckValue } from "@kernovale/identity-node";

// The ID must never be used again for another key.
const newId = () => `${new Date().toISOString().slice(0, 10)}-${randomBytes(3).toString("hex")}`;
for (const name of ["IDENTITY_OUTBOX_KEYS", "IDENTITY_RATE_LIMIT_KEYS", "IDENTITY_EMAIL_CODE_KEYS"]) {
  const key = randomBytes(32);
  console.log(`${name}='${JSON.stringify([{ id: newId(), state: "ACTIVE", key: key.toString("base64"), check: keyCheckValue(key) }])}'`);
}
const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256", privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
console.log(`IDENTITY_ACCESS_TOKEN_KEYS='${JSON.stringify([{ id: newId(), state: "ACTIVE", key: privateKey, check: signingKeyCheckValue(privateKey) }])}'`);
