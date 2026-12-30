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
learner's successful sync time.

## Local decisions and freshness

Partition authorization reads the **installed local view**. A check does
not contact the voter, request a revision proof, start a sync or wait for
the feed to catch up. This applies to ordinary and guarded partition
learners. Feed transport, the voter's own strong reads and identity key
management are separate from the local authorization lookup. This is not
the consistency contract of the full-database replica or voter API.

The [partition PDP](../internal/grant/partition_pdp.go) pins the installed
source ID, applied slot and provider revision for one evaluation. It
checks query slots and rechecks the view before returning. If the view
changes, it discards partial results and can retry locally (three attempts
total). An unusable view or exhausted retries fail closed. A slot is not
a global revocation watermark.
Two calls, even scope resolution followed by response verification, can
see different views. Scope cache hits are not permission to reuse an
earlier decision on a new request.

The sidecar and PDP check the age of the last successful sync. The CLI
defaults are `GRANT_PARTITION_MAX_STALENESS=45s`,
`GRANT_PARTITION_REFRESH_INTERVAL=2s` and a 15s long poll. A transport
failure does not renew the timestamp. With no successful sync or an
expired freshness window, checks fail closed (HTTP 503). A recent sync
does **not** establish that a particular source write was included. A
disconnected learner may still answer from its previous view within
the window. This setting is neither a serving lease nor a maximum
commit-to-deny latency.

### Local publication gap

The SDK can report a new ready source or slot before Grant has finished
validating and publishing its local marker. If the previous marker is
still fresh and the matching publication is in progress, the [local
reader](../internal/grant/partition_revision.go) can wait up to **125 ms**
for that publication, subject to caller cancellation. It then rechecks
the view. A timeout or failed validation does not authorize the old view.

This wait happens at most once across a pinned evaluation's retries.
A separate freshness check (including readiness) can wait independently;
raw `Query` checks the view without waiting. An unchanged long poll does
not trigger the wait. This is not a network timeout, a freshness extension,
an end-to-end latency bound or a revocation deadline.

### Direct API boundaries

- `POST /partition/check` (body) and the learner HTTP catalog (query)
  accept omitted, empty or `local` consistency. Explicit `linearizable`
  is rejected with 400, **not** downgraded. The same applies to SDK
  `Query`, `CheckProjectionPermission`, `PDP.CheckPermission` and the
  learner's HTTP/gRPC catalog getters. Raw SQL is not an authorization API.
- Direct SDK reads use the learner's `MaxStaleness` (default 45s).
  Embedded PDP calls also apply `PDPConfig.MaxStaleness` (default 30s);
  the tighter age limit wins. A failed view validation clears the
  installed marker. An empty feed can sync without becoming authorizing.
- `Sync`, `RunRefresh` and authenticated `POST /partition/sync` can contact
  the source. They are not decision APIs. A local policy lookup makes no
  network call. JWT authentication can still fetch JWKS on a cold cache,
  expiry or an unknown key; this is not an offline guarantee for the
  entire authenticated RPC.


### User batch SQL

The [partition user batch](../internal/grant/partition_user_batch.go)
normally groups IDs by action and resource type for `IN` queries. For
500 checks with at least 30 distinct action/type pairs, it instead uses
`VALUES` queries in chunks of up to 240 input positions. It matches exact
action/type/ID tuples, evaluates binding windows, and maps duplicates back
to their original positions. All chunks must use the same local slot.
Chunking bounds SQL parameters, not matching binding rows: several roles can
cover the same resource. A query failure fails the batch, not just one item.
These are internal query choices, not a change to the public batch limit.

### Agreement changes

**What this covers.** Agreement creation, PUT changes to status or time
bounds, and PATCH supplying any of those fields update affected initialized
projections in the [agreement transaction](../internal/grant/partition_projection_agreement.go).
It combines active source bindings with matching projected bindings,
including leftovers after a source deletion or disablement. V16 indexes
support exact agreement lookup, provider status reads and shared-role
checks. The transaction rotates affected provider revisions, removes
obsolete bindings and drops actions only for roles with no remaining
binding in that provider. Only active agreements restore eligible grants.
Other mutation paths can rebuild the projection after the source commit.

**Write success does not mean that learners have applied the change.**
There is no learner ACK barrier, serving lease or required watermark.
An old allow can be observed after successful termination until a new
view is installed or freshness expires. An independent grant can still
allow access after convergence. Measure propagation separately.


### Targeted voter wakeups

Each projection table event triggers one [strong status query](../internal/grant/partition_feed_watch.go)
per watching voter, not one query per provider. The watcher compares
provider revisions and hints registered scopes whose revision changed,
appeared or disappeared. If the query already sees later commits, hints
use the **query's applied slot**, not the older event slot. A covered
duplicate with unchanged revisions needs no new hint.

The first observation, missing or invalid markers, an unexplained new
event, conflicting revisions at one slot, a failed or stale read, or
reaching the 10,000-row query limit can cause a broadcast. The query
has a 250 ms context timeout. This is an optimization, not a delivery
guarantee: a failed subscription or a lost event may leave the learner
waiting for periodic sync. Keep SDK resync and explicit full-refresh
hints enabled. The watcher runs asynchronously; it does not gate a decision or a write response.

## Rollout and incident checks

1. Drain partition authorization traffic before mixing versions. Upgrade
   all writers and voter endpoints first. A v0.29.0 writer can rebuild
   without `$.revision`. V16 creates indexes, not missing projection
   markers. Use matching builds and rebuild before serving traffic.
2. After upgrade or restore, rebuild each registered provider on the voter
   with `POST /ops/partition/refresh?providerId=<id>` and
   `X-Grant-Master-Key`. Startup seeding can fail. Even an unchanged full
   rebuild rotates the revision; avoid repeated refreshes during catch-up.
3. Start matching learners and embedded clients. Wait for sync or call
   learner `POST /partition/sync` with `X-Grant-App-Auth-Key`. Check both
   a known allow and a known deny before routing traffic. An empty view
   cannot authorize. For Kubernetes guarded clients, see below.
4. Treat HTTP 503 as unavailable, not a denial. Check learner readiness,
   sync age and errors, then feed connectivity, token/provider binding
   and voter projection health. A stale allow calls for checking the
   relevant binding, independent grants and installed view. Do not force
   a refresh or sync while measuring automatic propagation.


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

The [direct source](../internal/grant/partition_direct.go) materializes
ordered JSON rows and chooses the result shape **inside one strong SQL
statement**. For at most 10,000 rows totaling at most 12 MiB of encoded
row data, the fast path returns one row per cell. Above either threshold,
the same statement returns groups of up to 16 rows per cell. There is no
second snapshot read or cross-slot assembly.

Both paths enforce the 1 MiB limit per 16-row group, including JSON
framing, and the snapshot byte budget. The extra row in the source limit
detects overflow rather than allowing truncation. The adapter restores
the integer allow flag and preserves nulls before passing typed rows to
the SDK. These thresholds select a local SQL representation; they do not
change wire pages or guarantee performance.

[Grant's feed and receiver](../internal/grant/partition_learner.go) use
`pkg/partition` for the wire and `pkg/partitionclient.Learner` for atomic
view installation, indexes and optional file-backed SQLite. Both direct
polling modes use the same bounded source callback. `OpenGuarded` uses
its own transport for synchronization. Do not bypass its identity checks
or assume the ordinary framed paging limits apply.

## Measuring revocation

Use synthetic grants with one known authorization path. Keep a separate
unaffected control. These observations describe the run, not an SLA.

| Observation | Record |
| --- | --- |
| A — client | Per-call start/end, deadline, transport status and decision. Count first attempts separately from retries. |
| B — server | Before/after samples of [batch RPC counters](deployment-images.md#배치-판정-가용성-확인) on the same learner and epoch, after outstanding calls drain. Compare RPCs, not individual checks. |
| C — high-cadence probe | Independently sample the affected tuple and control on each learner before, during and after the write. Use a fixed schedule; report actual gaps, missed samples and probe traffic separately. |

Use one monotonic clock for the write and probes. Record write start,
successful response and, only if instrumented, commit time. Report the
last observed allow, first explicit deny, any later allow, and the worst
learner delay. Separate requests already in flight at write response.
A timeout, 503 or missing sample is **not** a deny. If no deny is seen,
report the observation window as incomplete. A first deny is a sample,
not the exact installation time. The direct HTTP probe is not a batch
RPC and does not increment B. If probing over gRPC, account for its calls
in B. Do not insert a sync, write barrier or proof request into this test.

### Interpreting publication counters

On the learner, `GET /partition/metrics/batch-check-provider-user` with
`X-Grant-App-Auth-Key` includes a top-level `publication` object. Compare
counter deltas on the same learner without a restart. These are cumulative
local events, **not unique batch RPCs**. Readiness and HTTP probes can
affect them even though they do not increment the gRPC outcome counters.

| Fields in `publication` | Meaning |
| --- | --- |
| `publication_wait`, `publication_resumed` | Wait started; a usable view was observed after waiting. Resumption is not an allow. |
| `publication_timeout`, `publication_canceled` | Local wait timer expired or the caller canceled during the wait path. |
| `age_expired`, `not_ready`, `view_mismatch` | The recheck found an expired marker, missing or unready view, or a source/slot mismatch. |
| `missing_revision`, `validation_failed` | A pinned evaluation found no revision; the background publisher failed validation, respectively. |
| `rebaselines` | Number of completed cold-resync rebaselines (automatic on lineage mismatch or manual via `POST /partition/rebaseline`). |

The counters do not measure time spent waiting. A wakeup can be followed
by a failed recheck, so do not infer successful RPCs by subtracting
timeouts from waits.

## Local verification

Run the watcher, local batch and agreement checks separately from the scale fixture:

```sh
go test -mod=readonly ./internal/grant ./cmd/grant-partition-learner \
  -run '^Test(AgreementProjectionLifecycle|AgreementProjectionStaleBindings|ProjectionRefreshRotatesProviderRevision|PartitionLocalOnlyFreshness|PartitionGuardedNoRequestSync|PartitionRevisionAuthorization|PartitionWatcher.*|PartitionUserBatchMixed|AgreementTerminationAutoRefresh116)$' -count=1 -v
```

The [116-agreement fixture](../cmd/grant-partition-learner/agreement_termination_test.go)
uses sequential PATCH operations and parallel HTTP probes across affected
providers. It timestamps PATCH success **after readback**, not the storage
commit or a learner acknowledgement. Probes record body receipt and sleep
1 ms between attempts; this is not a fixed 1 kHz sample rate. It reports
last observed allow and first deny after PATCH success, plus first deny
from PATCH start. No observed allow is not a zero-duration sample. It
checks for three explicit denials and treats a subsequent allow during
that check as a failure. `GRANT_TERMINATION_STRICT_1S=1` gates first deny
from PATCH start on an isolated runner, not a production guarantee.

For the local gRPC batch and counter fixtures:

```sh
go test -mod=readonly ./cmd/grant-partition-learner \
  -run '^TestE2E10FakeProvidersPartitionLearner$/^BatchCheckProviderUser15x500$' -count=1 -v
go test -mod=readonly ./internal/api ./cmd/grant-partition-learner \
  -run '^Test(PDPBatchMetricsReturns|PDPBatchMetricsConcurrent|BatchMetricsAppAuth)$' -count=1
```


For paged transfer and interruption:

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
