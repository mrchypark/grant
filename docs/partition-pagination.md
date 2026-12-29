# Provider snapshot pagination and refresh

Grant uses Rhiza v0.56.0 **framed snapshots**, not a management list
cursor. The authorization unit is still the complete
`provider_authz_projection` for one authenticated provider. Pages are
transport frames within a response, not SQL offsets or separately usable
authorization views. Never assemble a projection from independent reads.

## Deployment

- Configure the voter's existing provider/token registry and the learner's
  `GRANT_PARTITION_ENDPOINT` (exact HTTPS URL ending in `/partition`),
  `GRANT_PARTITION_PROVIDER` and `GRANT_PARTITION_TOKEN`. Keep bearer
  tokens private. The registry, not the caller, chooses the partition and
  table. Use matching voter and learner builds.
- `GRANT_PARTITION_LONG_POLL_WAIT` (CLI default `15s`) selects the SDK
  feed when positive. Keep it plus the refresh interval below
  `GRANT_PARTITION_MAX_STALENESS`. Zero selects snapshot polling.
  The SDK owns feed resume, change application and full resynchronization.
  A wakeup hint is not a grant, a delta, or proof of freshness.
- The server and receiver set `partition.WithLimits` locally. No caller
  query parameter or new environment variable increases these budgets.
  A row must fit one page. Account for the full snapshot, indexes and the
  previous view during replacement; paging is not constant-memory SQL.
  The optional voter cache (`GRANT_PARTITION_CACHE_DIR`,
  `GRANT_PARTITION_CACHE_MAX_BYTES`) is not an authorization source.

## Consistency

The direct voter performs one strong read in rowid order, taking the slot
and rows from the same result. The managed voter uses
`ManagedSourceWithLimits`. The feed key columns are `partition_id` and
`entry_key`, not just the shared provider ID. The server does not trust
hints in place of a source read. A failed transfer cannot advance the
learner's successful sync time. Local checks may still use the previous
complete view within their configured staleness window. A linearizable
query must refresh successfully; do not substitute a local allow on error.

The management API's `ListRoleBindingsPageAuthorized` and `nextCursor`
are unrelated to replication. After upgrading the projection schema,
refresh the normalized projection on the voter before serving decisions.

## Budgets and implementation boundaries

| Budget | Grant setting |
| --- | ---: |
| Rows per SDK page | 4,096 |
| Uncompressed bytes per page | 16 MiB |
| Rows per snapshot | 70,000 |
| Snapshot byte budget | 64 MiB |

At 14 columns, 70,000 rows use 980,000 of the SDK's 1,000,000 cells.
These are ceilings, **not guaranteed capacity**. Source SQL result,
working-memory, row size and receiver limits can reject smaller snapshots.

The [direct source](../internal/grant/partition_direct.go) works around
the ordinary SQL result ceiling of 10,000 rows by grouping 16 ordered rows
per SQLite JSON cell **inside the same statement**. Only the local adapter
sees this JSON. It restores the integer allow flag, retains nulls and
passes typed rows to the SDK. A group over the 1 MiB SQL cell limit fails
the read. The extra row in the SQL limit detects overflow; it is never
installed as a truncated snapshot. Keep the column order, numeric field
and feed key indexes aligned with the projection DDL.

[Grant's feed and receiver](../internal/grant/partition_learner.go) use
`pkg/partition` for the wire and `pkg/partitionclient.Learner` for atomic
view installation, indexes and optional file-backed SQLite. Both direct
polling modes use the same bounded source callback, including when a
linearizable query triggers a refresh. The separate Kubernetes guarded
constructor owns its own transport; it does not use this callback. Do not
assume framed paging support there or bypass its identity checks.

## Local verification

```sh
GRANT_PARTITION_SCALE=1 go test -mod=readonly ./internal/grant \
  -run '^TestPartition(InterruptedPagedSync|Scale)$/^220000$' -count=1 -v -timeout=10m
```

The size label counts logical grants, not transmitted rows. Check for
more than 10,000 physical rows, multiple snapshot pages in one HTTP
response, then a smaller resumed change response after revocation,
an advanced slot and denial of the revoked permissions. The interruption
case truncates an HTTP response and retries without publishing a partial
view. This is not a managed-cluster or Kubernetes recovery test.
