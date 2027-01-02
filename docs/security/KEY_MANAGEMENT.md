# Key Management Runbook — design
Host manages key storage and provisioning; do not store real values in source/CI logs. Separated independent key purposes (JWT signing ES256, TOTP / OIDC verifier / outbox encryption, OTP and recovery HMAC, rate-limit pseudonymization/fingerprint where used). Separate environments/products. Key IDs, active plus allowed historical versions; unknown, revoked or unavailable necessary key fails closed. CSPRNG for UUID/token/salts, AES-256-GCM nonce 96b unique per key and tag 128b, authenticated context purpose/record binding. High-entropy token digests SHA-256; keyed HMAC for low entropy. Avoid manual crypto primitives; validate library vectors and format before use.

```mermaid
stateDiagram-v2
  [*] --> Provisioned
  Provisioned --> Active: Validate and deploy
  Active --> VerificationOnly: New active version
  VerificationOnly --> Retired: Expiry / data migration complete
  Active --> Revoked: Compromise
  VerificationOnly --> Revoked: Compromise
  Retired --> [*]
  Revoked --> [*]
```

## Planned rotation
1. Inventory current key versions and affected purpose/data. Stage new material in trusted secret manager, verify key type/strength and access.
2. Distribute verification/decrypt support consistently to all replicas/workers before switching active signing/encryption key. Test old+new and wrong key.
3. Switch active version. JWT old verification overlap limited to access lifetime, idle timeout, 5 seconds and the rollout ([M3 decision A5](../milestones/M3-CHECKPOINT-A.md#a5-access-tokens-and-keys)); no indefinite overlap; the steps are in the [identity-node README](../../packages/identity-node/README.md#signing-keys). For encrypted durable data, safely re-encrypt under new key with new nonce, check readback, migrate all references before retirement. HMAC keyed records require expiry/reissue plan; never silently break valid recovery codes; rotate batches only through approved recovery workflow.
4. Remove old key after no valid dependence and review. Record evidence without material.
5. Compromise emergency: revoke affected key/version promptly, invalidate affected credentials/sessions and proof as needed; no overlap on compromised key. Escalate to incident owner and notify as policy requires. Reassess backup access and re-encryption. Actual rotation procedure validated by SP-005, not yet run.
