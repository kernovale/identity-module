// Prints new keys for .env. In production, create them once and put them into the secret store.
import { randomBytes } from "node:crypto";
import { keyCheckValue } from "@kernovale/identity-node";

for (const name of ["IDENTITY_OUTBOX_KEYS", "IDENTITY_RATE_LIMIT_KEYS", "IDENTITY_EMAIL_CODE_KEYS"]) {
  const key = randomBytes(32);
  // The ID must never be used again for another key.
  const id = `${new Date().toISOString().slice(0, 10)}-${randomBytes(3).toString("hex")}`;
  console.log(`${name}='${JSON.stringify([{ id, state: "ACTIVE", key: key.toString("base64"), check: keyCheckValue(key) }])}'`);
}
