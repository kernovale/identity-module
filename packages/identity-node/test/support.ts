import { randomBytes } from "node:crypto";
import { checkConfiguration, type IdentityConfigurationInput, type NormalizedPassword } from "@kernovale/identity-core";
import { keyCheckValue, type KeyDefinition, type KeyState } from "../src/index.js";

export const newKey = (id: string, state: KeyState = "ACTIVE", key: Uint8Array = randomBytes(32)): KeyDefinition => ({ id, state, key, check: keyCheckValue(key) });
export const normalized = (text: string) => text as NormalizedPassword;
export const linkMode: IdentityConfigurationInput = { verification: { confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, productWords: ["Kernovale"], trustedProxies: "none" };
export const codeMode: IdentityConfigurationInput = { ...linkMode, verification: { mode: "OTP" } };
export const settings = (input: IdentityConfigurationInput = linkMode) => checkConfiguration(input);
export const at = <T>(list: readonly T[], index: number): T => {
  const item = list[index];
  if (item === undefined) throw new Error(`nothing at ${String(index)}`);
  return item;
};
