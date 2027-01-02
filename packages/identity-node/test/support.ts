import { generateKeyPairSync, randomBytes } from "node:crypto";
import { checkConfiguration, type IdentityConfigurationInput, type NormalizedPassword } from "@kernovale/identity-core";
import { keyCheckValue, signingKeyCheckValue, type KeyDefinition, type KeyState, type SigningKeyDefinition } from "../src/index.js";

export const newKey = (id: string, state: KeyState = "ACTIVE", key: Uint8Array = randomBytes(32)): KeyDefinition => ({ id, state, key, check: keyCheckValue(key) });
/** Both halves in PEM. */
export const newPair = (namedCurve = "P-256") => generateKeyPairSync("ec", { namedCurve, privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
export const newSigningKey = (id: string, { privateKey } = newPair()): SigningKeyDefinition => ({ id, state: "ACTIVE", key: privateKey, check: signingKeyCheckValue(privateKey) });
export const normalized = (text: string) => text as NormalizedPassword;
export const linkMode: IdentityConfigurationInput = { verification: { confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: "none" };
export const codeMode: IdentityConfigurationInput = { ...linkMode, verification: { mode: "OTP" } };
export const settings = (input: IdentityConfigurationInput = linkMode) => checkConfiguration(input);
export const at = <T>(list: readonly T[], index: number): T => {
  const item = list[index];
  if (item === undefined) throw new Error(`nothing at ${String(index)}`);
  return item;
};
