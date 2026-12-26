# Google OIDC (OIDC-001–004)
- OIDC-001: browser authorization code flow + S256 PKCE, unique state/nonce, short-lived single-use transaction, bound browser context, trusted redirect key/allowlist (no open redirect). Validate provider issuer, subject, ID token signature, audience/azp where applicable, expiry, nonce and other required claims via vetted library. Exchange outside DB transaction; mark transaction single-use, fail safely on uncertain exchange; revalidate state prior to mutation. No provider access/refresh token stored. Provider identity is issuer+subject, not email; Google-only one Google link/account. No automatic email update from provider.
- OIDC-002: linked subject logs in only to linked active account, applicable local MFA mandatory. Unlinked new identity may create account; Google authoritative verified Gmail/verified Workspace email establishes ownership per approved policy; non-authoritative/absent verification requires own verification. If email already claimed by local account, move to restricted linking challenge, prove existing account primary + local MFA and new Google identity; never silently link by email. Recheck claim/subject uniqueness atomically, reject conflicts safely.
- OIDC-003: signed-in link/unlink requires reauthentication grant, new Google proof for link, at least one currently usable primary method after unlink, no auto-link based on email. Sensitive mutation increments security version, revokes sessions and notifies. Google-only password set requires fresh proof of same Google identity; generic forgot-password does not add password.
- OIDC-004: LOGIN, LINK, REAUTH intents isolated and cannot be substituted. Reauth validates fresh transaction with same subject; do not promise provider prompted password unless verifiable. Browser callback GET is protocol exception; redirect only to allowlisted destination, no Identity access/refresh token in URL, use protected cookie/continuation. Restricted workflow until requirements met. V1 browser reference adapter; complete native mobile Google adapter V1.1 candidate.

```mermaid
sequenceDiagram
  participant B as Browser
  participant I as Identity
  participant G as Google
  participant D as DB
  B->>I: POST start
  I->>D: Bind state / nonce / PKCE / intent
  I-->>B: Authorization URL
  B->>G: Browser auth
  G-->>I: Callback code + state
  I->>D: Validate/consume OIDC transaction
  I->>G: Exchange code + verify ID token
  I->>D: Recheck subject and claim under lock
  alt Local account match needs proof or MFA
    I-->>B: Restricted workflow context
    B->>I: POST continuation / required verification
  else All policy satisfied
    I->>D: Commit account/session
    I-->>B: Protected credential handoff
  end
```

Acceptance: wrong state/nonce/PKCE/issuer/audience/signature/expiry, replay/disallowed redirect or intent rejects; existing email never silently links; concurrent same subject uniqueness; Google non-authoritative email cannot activate without own proof; suspended/locked MFA policy respected; unlink last method fails; provider email drift not auto applied; link/unlink versions/revoke/notification; no tokens in URL/log.
