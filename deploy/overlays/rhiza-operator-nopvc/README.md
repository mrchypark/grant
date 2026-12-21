# Grant + Rhiza v0.49.2 Operator NoPVC (VersityGW + Automatic Recovery)

This directory documents the NoPVC deployment shape for Grant running in Rhiza
`v0.49.2` managed runtime mode (`RHIZA_APP_MODE=managed`, `automaticRecovery: "A"`).

## Components

- `versitygw.yaml`: pinned Versity Gateway v1.8.0 POSIX S3 object store (`grant-object-store:9000`).
- `recovery-rbac.yaml`: namespace-scoped RBAC supplement for `rhiza-operator` and `rhiza-managed-host` targeting stable Service `grant-sql`.
- `backup-cronjob.yaml`: hourly `CronJob` triggering `POST /ops/backups` and checking `GET /ops/backups` against `http://grant-sql:8080`. Grant writes logical JSON snapshots to VersityGW S3 at `<objstore_prefix>/grant-backups/grant-*.json` (using writable `/tmp/grant-backups` on `readOnlyRootFilesystem: true`).

## Runtime Profile (`runtime` Immutable Secret)

Rhiza `v0.49.2` uses a flattened `V1Alpha2RuntimeProfile` JSON schema (no nested
recovery object and no `EmbeddedRuntime` field):

- `InitImage`: Rhiza `v0.49.2` operator image pinned by digest.
- `WriterImage`: Grant image pinned by digest.
- `Service`: `grant-sql`
- `Policy`: `{ "failureGraceSeconds": 90, "cooldownSeconds": 60, "maxRecoveriesPerDay": 2 }`
- `ProfileSecretName`: `runtime`
- `PeerPort`: `9090`
- `ApplicationProtocol` / `EvidenceFormat`: `rhiza-managed-request-append-only/v1`
- `Storage`: `enable_reconfiguration: true`, `objstore_durability: "before-ack"`, and optional S2 inline archive (`objstore_archive_compression: true`, `objstore_archive_inline: true`) on fresh prefixes.

## Restore

1. Download the desired `grant-*.json` snapshot from VersityGW (`<objstore_prefix>/grant-backups/`).
2. Restore into a fresh empty data directory using `grant migrate-restore --snapshot <file> --data-dir <new-dir>` (or `grant migrate-prepare-cluster --snapshot <file>` for a fresh multi-voter target).
