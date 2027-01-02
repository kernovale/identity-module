# Reference Deployment
**Planned:** no live deployment exists. Each product owns API, workers, identity schema and business schema; no centralized server or SSO.

```mermaid
flowchart TB
  C[Clients] --> RP[HTTPS reverse proxy]
  RP --> A[API process]
  A --> D[(PostgreSQL identity and product schemas)]
  W[Worker process] --> D
  A --> G[Google OIDC]
  W --> E[SMTP provider]
  K[Secret manager / key provider] --> A
  K --> W
  M[Host migration pipeline / DDL role] --> D
```

Local development combined runtime permitted with Compose test PostgreSQL and mail capture; production independent API and worker processes, explicit start/stop, graceful shutdown. No auto-migrate on import/start. Separate runtime/migration privileges; no DDL runtime; secure provider secrets outside image/log. Trust proxy headers only from approved ingress: list it in `trustedProxies` ([identity-nestjs](../packages/identity-nestjs/README.md)). Readiness should assess required DB/keys/config; liveness not disclose health detail publicly. Worker metrics include backlog, oldest pending, failed delivery, lease expiry; no secret payload. Mandatory state check fail closed (503), optional providers only when disabled by config. Email delivery not required to commit security changes, registration/resets asynchronous.

## Worker tasks
Allow a worker at least 60 seconds to stop, with the default limits. Killing it earlier can send mails twice.

Outbox claim short transaction (row-lock/skip locked where validated), claim token and lease, external send outside; verify not expired/cancelled before send, finalize with ownership fence; backoff, terminal failure, cleanup. Duplicate email possible (at-least-once); stale proof never valid. Email-change finalizer scans candidates then locks account first and rechecks change/claim/version/deadline; no generic jobs table.

```mermaid
flowchart TD
  A[Committed outbox message] --> B[Worker claims lease]
  B --> C{Not expired and still relevant?}
  C -->|No| X[Terminal / purge secret payload]
  C -->|Yes| D[Deliver outside transaction]
  D -->|Success| E[Finalize if claim token matches]
  D -->|Retryable failure| F[Backoff and release]
  F --> B
  D -->|Permanent failure or expiry| X
  B -->|Worker crash / lease expires| F
```

## Retention job
A scheduled Host job, separate from API and worker, deletes expired data with its own maintenance role. It respects retention, batches and lock order, and records each run so that the Host can alert on missed ones. The worker clears only outbox payloads that are no longer needed.

## Migration and recovery
Host pipeline coordinates identity-specific versioned migrations then product migrations; exact separate schema history validated SP-002. Test clean and prior supported version data upgrade, constraints and compatibility. Runtime uses least privilege. Rolling upgrade only if old/new API/workers are compatible; otherwise maintenance window. Backup & restore drill or reviewed roll-forward for destructive transforms. Never assume reversible DDL. No production migration or rollback without owner approval. Host selects cloud/platform/monitoring; no mandatory Redis/Kubernetes. Key rotation and incident response in security docs.
