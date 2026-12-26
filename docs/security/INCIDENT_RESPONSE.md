# Incident Response — owner runbook
Not an operational deployment claim. Host owner assigns contacts, monitoring, channels, escalation and legal/privacy obligations before production. Use private vulnerability reporting (root SECURITY.md).

1. Triage (credential leak, suspicious reuse, privilege escalation, provider outage, outbox backlog, DB inconsistency). Capture sanitized trace, deployment, event IDs, times and impacted key/session/account scope. Do not export raw token, password, MFA secret, or unnecessary personal data.
2. Contain: revoke affected sessions/keys and compromised external credentials promptly via approved operator route; isolate affected process/config; fail closed if authority unavailable. Freeze unsafe deploys. No admin MFA bypass.
3. Investigate evidence (append-only security events, CI/migrations, provider/infra logs) using limited role access; preserve evidence per approved policy.
4. Fix with reviewed PR, regression/security tests, migration/roll-forward and restoration plan; notify affected parties under applicable policy.
5. Verify new key/material, session invalidation, normal account flows, data integrity, worker recovery; monitor for recurrence.
6. Owner approves recovery/release; publish sanitized incident summary, corrective actions, ownership and follow-up date. Update threat model/matrix.

Simulate key loss, DB outage, refresh misuse, worker crash and backup restore in non-production M7; record expected/actual findings and mitigations.
