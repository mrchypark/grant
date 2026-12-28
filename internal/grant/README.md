# `internal/grant/` — Core Domain, Authorization, and Rhiza Store

`internal/grant` implements Grant's authorization engine, external identity verification, lifecycle management, and replicated SQLite storage on top of Rhiza (version pinned in [go.mod](../../go.mod)).

## Key Areas

- **Configuration & Runtime Store**: [config.go](config.go), [runtime.go](runtime.go), [service_replica.go](service_replica.go), [partition_pdp.go](partition_pdp.go)
  - Supports `embedded` (voter), and `replica` (`grant-learner`) runtime modes plus provider-scoped partition feeds (`PartitionPDP` / `grant-partition-learner`).
  - Voter-local authorization reads use `capabilityAuthorizationRead` with `pinnedReadScope` snapshot pinning (`readAtFence`).
  - `ReadPreferStrong` falls back to local reads on `rhiza.ErrNotReady`, `rhiza.ErrQuorumUnavailable`, `rhiza.ErrDurabilityUnavailable`, `context.DeadlineExceeded`, or `"unavailable:"` prefix.
- **Schema & Indexes**: [store_schema.sql](store_schema.sql), [store_indexes.sql](store_indexes.sql), [store_schema.go](store_schema.go), [store_bootstrap.go](store_bootstrap.go)
  - Any schema or index change must be documented in [docs/database-schema.md](../../docs/database-schema.md).
- **Authorization & Reverse Lookup**: [store_authz.sql](store_authz.sql), [store_lookup_resources.sql](store_lookup_resources.sql), [store_authz.go](store_authz.go), [service_core.go](service_core.go), [service_lookup_resources.go](service_lookup_resources.go), [service_user_authz.go](service_user_authz.go), [service_decisions.go](service_decisions.go)
  - `EvaluateUserActions` batches checks in 90-row `VALUES` chunks.
  - `LookupResources` performs bounded, cursor-paginated reverse lookup (`limit` `1..1000`, default `100`) using `idx_role_bindings_resource_lookup` (added in migration `v7`).
- **External Identity Verification**: [auth_external.go](auth_external.go), [auth_jwks.go](auth_jwks.go)
  - Performs local JWT/JWKS signature verification (`RS256`, `ES256`, `EdDSA`) with one shared in-flight JWKS refresh per verifier and independently cancelable callers.
- **Local archive recovery**: [local_storage_recovery.go](local_storage_recovery.go) (`restore-local-storage`)
