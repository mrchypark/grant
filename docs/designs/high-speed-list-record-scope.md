# Design Specification: High-Speed Per-Record List Authorization (Exposure + Grant)

> Historical design, not a latency guarantee. The current [local decision
> contract](../partition-pagination.md#local-decisions-and-freshness) pins
> one evaluation, not separate list and response calls. No voter read or
> refresh is on the authorization path. Revocation propagates asynchronously;
> use [observations](../partition-pagination.md#measuring-revocation), not
> the timing estimates below, to assess a deployment.

## 1. Problem & Goal

When `exposure` proxies list endpoints of untouched external or off-the-shelf backends (such as PocketBase `GET /api/collections/{col}/records`) with per-record authorization enforced by `grant`, the public list URL path must remain unchanged while returning only records authorized for the calling user.

The 1st-pass implementation (`RecordScope` + `fexpr` filter injection + `ResponseAuthorization`) works for small deployments, but hits severe latency and scalability limits:

1. **Voter round-trip & Raft quorum fence on every list call**: `PartitionPDP.DecideHttpCapability` (`internal/grant/partition_pdp.go`) rejects `RecordScope` and `ResponseAuthorization` with `412`, forcing every list request onto a voter with a linearizable `SELECT 1` quorum fence. In addition, `decodeProjectedCatalog` omits `responseResources`, breaking `catalogDigest` verification for catalogs with expansions.
2. **N+1 candidate evaluation & missing index**: `authorizedRecordScope` (`internal/grant/service_record_scope.go`) scans `DISTINCT resource_id` across the *entire organization* without a matching composite index, then evaluates up to 1,000 candidates in 90-row chunks (up to 14 sequential SQLite queries).
3. **Hard scalability cliffs**:
   - Org-wide `maxCandidates = 1000` causes `503` (Exposure `502`) for *every* user in an org once the org has 1,001 active bindings—even a user with 1 permitted record.
   - Per-user `MaxIDs <= 199` and the combined `client_clauses + len(IDs) <= 200` guard (`exposure/internal/capability/record_scope.go`) break power users and org admins.
   - Decision wire payload is capped at `64 KiB`, and `fexpr` `id = "..." || ...` URL expansion hits HTTP URI limits and SQLite expression depth limits above ~250–300 IDs.
4. **`expand` (`ResponseAuthorization`) double-hop & page-wide failure**: Post-upstream verification performs a second network round-trip, second JWT verification, second Raft fence, and re-runs `authorizedRecordScope` (checking root IDs 3 times). One unauthorized expanded child rejects the entire list page with `403`.

**Goal**: Deliver sub-millisecond authorization overhead and seamless scaling from `0` to `100,000+` authorized records for untouched external backends (PocketBase and other query-grammar REST backends), **without changing the public list URL path or modifying upstream backend code**.

---

## 2. Non-Goals & Security Invariants

1. **No Upstream Code Changes**: No custom PocketBase hooks, SQLite `ATTACH` volumes, or upstream scope-header middleware are required.
2. **Public List URL Unchanged**: Clients continue calling `GET /api/collections/{col}/records?...` (or equivalent list path) with standard query parameters.
3. **No Implicit Wildcards (`*`)**: `*` retains no wildcard meaning in `role_bindings`. Org/collection-wide read grants use an explicit, digest-bound `containerScope` tuple in the capability catalog.
4. **Fail-Closed Freshness & Input Safety**:
   - Stale or unsynced `PartitionLearner` projections (`!IsFresh(MaxStaleness)`) fail closed with `503`.
   - Client filter strings are always AST-parsed and re-rendered against `allowedFields` before pushdown; raw text never escapes the authorization conjunction.
5. **No Existence-Oracle Leaks**: Post-filtering never returns upstream's unfiltered `totalItems` and never exposes `len(ScopeSnapshot.IDs)` as `totalItems` (upstream may have deleted records that still have bindings in Grant).

---

## 3. Architecture Overview

```mermaid
flowchart LR
    C["Client (GET /api/collections/plants/records?...)"] --> E["Exposure HTTP Proxy"]
    subgraph Exposure Process
        E --> P["In-Process pkg/pdp (PartitionLearner + JWKSVerifier)"]
        P --> SC["Slot-Pinned ScopeSnapshot Cache"]
        P --> SQL["Local SQLite (provider_authz_projection)"]
        E --> PL["Adaptive List Planner"]
        PL -->|"Tier 0: Container / Empty"| T0["0 IDs pushed (tenantField filter or empty)"]
        PL -->|"Tier 1: 1..250 IDs"| T1["query_grammar pushdown (fexpr)"]
        PL -->|"Tier 2: >250 IDs"| T2["response_filter streaming post-filter"]
    end
    V["Grant Voter (/partition feed)"] -. "Long-poll + WatchTables" .-> P
    T0 --> U["Upstream Backend (PocketBase, untouched)"]
    T1 --> U
    T2 --> U
    U --> RA["In-Process ResponseAuthorization (same AppliedSlot)"]
    RA --> C
```

---

## 4. Grant Changes (`internal/grant` & `pkg/pdp`)

### 4.1 Covering Indexes

1. **`PartitionLearner` (`internal/grant/partition_learner.go`)**: Add two covering indexes on the local projection table `provider_authz_projection` in both `newPartitionLearner` and `OpenGuardedPartitionLearner`:
   - `idx_pap_scope_scan`: `(entry_kind, partition_id, organization_id, action_id, resource_type, subject_type, subject_id, resource_id)` — resolves all authorized `resource_id`s for a user (direct user + org + user's groups) in **1 SQLite query**.
   - `idx_pap_resource_check`: `(entry_kind, partition_id, organization_id, action_id, resource_type, resource_id)` — batch-checks deduplicated `ResponseAuthorization` child IDs in **1 SQLite query**.
2. **Voter Store (`internal/grant/store_schema.go` & `docs/database-schema.md`)**: Add `idx_role_bindings_org_scope` on `role_bindings (provider_id, resource_type, subject_organization_id, state, resource_id)` and document it in `docs/database-schema.md`.

### 4.2 `PartitionPDP` Full Support for `RecordScope` & `ResponseAuthorization`

1. **Fix `responseResources` decoding**: Update `decodeProjectedCatalog` / `buildActiveHTTPCatalogWithPEP` (`internal/grant/partition_pdp.go`) to unmarshal and populate `ActiveHttpCapabilityCatalog.ResponseResources` so `catalogDigest` matches for catalogs with expansions.
2. **Remove `412` block**: Implement `RecordScope` and `ResponseAuthorization` in `PartitionPDP.DecideHttpCapability`.
3. **Slot-Pinned `ScopeSnapshot` Cache**:
   - Immutable snapshot exposing read-only accessors (`Slot()`, `NextWindowBoundary()`, `ContainerAllowed()`, `Len()`, `Contains(id)`, `SortedIDs()` defensive copy) so concurrent in-process callers share `IDSet` lookups zero-copy without map-mutation races.
   - Keyed by `(AppliedSlot, organizationID, userID, actionID, resourceType, containerKey)` in a bounded clear-on-full cache (1,024 entries) inside `PartitionPDP`.
   - When `PartitionLearner.Sync` advances `AppliedSlot`, stale entries are evicted immediately (**zero extra staleness**); older out-of-order evaluations never rewind `scopeSlot`.
   - `NextWindowBoundary` tracks the earliest timestamp strictly after `now` across both active `valid_until` boundaries (including `ContainerScope` grants) and future `valid_from` boundaries, ensuring neither stale grants nor stale denials persist past a window transition.
4. **JWT Digest Cache (`internal/grant/auth_jwks.go`)**:
   - Add a bounded clear-on-full cache (4,096 entries) mapping `sha256(JWKSURL, Issuer, Audience, ClientID, bearer)` → `(ExternalIdentity, expiresAt)` with `TTL = min(jwt.exp, now + 30s)`, cleared on every JWKS refresh so revoked signing keys are never honored from cache.
5. **Typed In-Process Scope API (`pkg/pdp/pdp.go`)**:
   - Export `ResolveRecordScope` and `VerifyResponseReferences` (returning `*ScopeSnapshot` / per-reference allow map directly in Go without 64 KiB JSON serialization) so `exposure` can execute Tier 0/1/2 and `expand` checks in-process on a single pinned `AppliedSlot`.

### 4.3 Voter Path Cleanup (`service_record_scope.go` & `service_response.go`)

- Replace the 2-pass org-wide `role_bindings` scan + 90-row `EvaluateUserActions` loop in `authorizedRecordScope` with a single query modeled on `store_lookup_resources.sql` (eliminating the cross-user `maxCandidates = 1000` false-positive cliff).
- In `responseDecision`, deduplicate `(Action, ResourceType, ID)` checks and verify root IDs once instead of three times.

---

## 5. Catalog Schema Extensions (Backward-Compatible Optional Fields)

All new fields are optional so existing v1 catalogs remain valid without migration:

```json
{
  "recordScope": {
    "filterParameter": "filter",
    "rowKey": "id",
    "grammar": "fexpr",
    "maxIds": 250,
    "maxFilterBytes": 16384,
    "allowedFields": ["created", "id", "isArchive", "name", "organization", "updated"],
    "sortParameter": "sort",
    "containerScope": {
      "resourceType": "collection",
      "resourceId": "plants",
      "actionId": "patch-data.plant.read",
      "tenantField": "organization"
    },
    "pagination": {
      "pageParameter": "page",
      "pageSizeParameter": "perPage",
      "skipTotalParameter": "skipTotal",
      "totalOverflowMode": "sentinel"
    },
    "responseEnvelope": {
      "recordsPointer": "/items",
      "totalItemsField": "totalItems",
      "totalPagesField": "totalPages",
      "pageField": "page",
      "perPageField": "perPage"
    }
  },
  "responseAuthorization": {
    "rootKey": "plant",
    "recordsPointer": "/items",
    "expansionField": "expand",
    "queryParameter": "expand",
    "maxDepth": 2,
    "maxRecords": 2000,
    "unauthorizedPolicy": "omit"
  }
}
```

- **`containerScope`**: Optional. When granted for `(org, user)`, authorizes collection-wide access scoped by `tenantField = "<verifiedOrg>"` (or passthrough if `tenantField == ""` on a single-tenant upstream).
- **`maxIds`**: Pushdown threshold cap raised from `199` to `250`, decoupled from client filter expression count (`<= 64`).
- **`responseEnvelope`**: Required only to enable Tier 2 (`response_filter`) post-filtering when `len(SortedIDs) > maxIds`; if omitted, exceeding `maxIds` continues to fail closed (`503`/`502`).
- **`pagination.totalOverflowMode`**: `"sentinel"` (default for PocketBase: `totalItems: -1, totalPages: -1` + `X-Exposure-Total-Skipped: true` when scan budget is exceeded) or `"strict"` (fail closed beyond budget).
- **`responseAuthorization.unauthorizedPolicy`**: `"deny"` (default, backward-compatible `403` on any unauthorized child) or `"omit"` (strip unauthorized child objects from `record[expansionField][rel]` while keeping the authorized parent row).
- **`responseAuthorization.maxRecords`**: Ceiling raised from `200` to `2000` reference edges (with `<= 500` distinct deduplicated child IDs).

---

## 6. Exposure Changes (`exposure/internal/capability`)

### 6.1 Dual PDP Backend Support: In-Process `pkg/pdp` + Sidecar Batch-Filter RPC

Exposure supports **both** execution topologies behind the same internal `ScopeBackend` interface so operators can choose between zero-hop performance and decoupled sidecar releases:

1. **In-Process `pkg/pdp` Mode (Zero-Hop, Best for Tier 2 Large Scopes)**:
   - Import `github.com/mrchypark/grant/pkg/pdp` in `exposure/go.mod`.
   - Configured via `EXPOSURE_GRANT_PARTITION_ENDPOINT`, `EXPOSURE_GRANT_PARTITION_TOKEN_FILE`, `EXPOSURE_GRANT_PARTITION_DATA_DIR`, `EXPOSURE_JWT_*`.
   - `Proxy.Refresh`, `ResolveRecordScope`, and `VerifyResponseReferences` call `pdp.PDP` directly in Go (0 TCP/gRPC hops, 0 JSON marshal/unmarshal, 0 Raft quorum fences; `ScopeSnapshot.IDSet` pointer shared 0-copy across 50,000+ IDs).
2. **Sidecar Mode (`grant-partition-learner` gRPC/HTTP on `127.0.0.1`)**:
   - Keeps `exposure` and `grant` releases completely decoupled without rebuilding `exposure`.
   - **Tier 0 / Tier 1**: Uses existing `DecideHttpCapability` RPC (now served locally by `PartitionPDP` in ~0.4–1.0 ms with 0 Raft hops; returns `containerAllowed: true` or `recordScope.ids` up to `250`, or `scopeOverflow: true` when `len(IDs) > maxIds`).
   - **Tier 2 (`scopeOverflow: true`)**: Instead of serializing 50,000 IDs over the 64 KiB wire, Exposure fetches each upstream batch (e.g., 120–500 candidate IDs) and calls the existing `UserBatchCheck` RPC (already implemented on `PartitionPDP` and gRPC `DecisionService`) with only the batch's candidate IDs—returning the compact boolean allow mask (~0.5–1.0 ms per batch, zero 64 KiB overflow).
   - **Post-upstream `expand` (`ResponseAuthorization`)**: Calls `DecideHttpCapability` with deduplicated `responseReferences` (served locally by `PartitionPDP` in ~0.5 ms), with optional per-reference allow bitmap when `unauthorizedPolicy == "omit"`.

### 6.2 Adaptive List Executor (Zero Public URL Change)

Given a `ScopeSnapshot` for the current `AppliedSlot`:

1. **Empty (`!ContainerAllowed && len(SortedIDs) == 0`)**:
   - Short-circuit immediately (return synthetic empty envelope or push `1 = 0`), leaking zero existence information.
2. **Tier 0 — Container Short-Circuit (`ContainerAllowed == true`)**:
   - If `containerScope.tenantField != ""`: push `(tenantField="<verifiedOrg>") && (<clientFilter>)` via the declared `query_grammar` (**0 IDs enumerated**).
   - If `containerScope.tenantField == ""`: forward `<clientFilter>` unchanged.
   - Upstream executes native sorting, pagination, and exact `totalItems` in 1 round-trip.
3. **Tier 1 — `query_grammar` Pushdown (`1 <= len(SortedIDs) <= maxIds`, default `250`)**:
   - Keep `query_grammar` behind a small `FilterGrammar` interface (`fexpr` implemented first; future off-the-shelf backends like `postgrest` or `id_list_param` plug in cleanly without changing planner logic).
   - Emit compact `fexpr` (`id="a"||id="b"||...`), prepending `tenantField="<verifiedOrg>"` when declared.
   - Decouple client expression count (`<= 64`) from authorized ID count (`<= 250`).
   - Upstream executes native sorting, pagination, and exact `totalItems` in 1 round-trip.
4. **Tier 2 — `response_filter` Streaming Post-Filter (`len(SortedIDs) > maxIds`)**:
   - Requires `responseEnvelope` in catalog; works regardless of backend query dialect.
   - **Mode 2A (Tenant-bounded streaming scan — default when `tenantField != ""` or `len(SortedIDs) > 2000`)**:
     - Send internal `GET` batches to the same upstream path with `filter = (tenantField="<verifiedOrg>") && (<clientFilter>)`, `sort = <clientSort>,<rowKey>` (deterministic tie-breaker), `perPage = clamp(reqPerPage * 4, 100, 500)`, and `skipTotal = 1`.
     - Filter each batch's `recordsPointer` items in memory against `ScopeSnapshot.IDSet` (~15 ns/record), skipping `(reqPage - 1) * reqPerPage` authorized matches and collecting `reqPerPage` items.
     - Enforce a bounded scan budget (e.g., `maxScanRows = 2000` / `maxBatches = 10`). If upstream reaches EOF within budget, emit exact `totalItems` and `totalPages`; otherwise emit `totalItems: -1, totalPages: -1` + `X-Exposure-Total-Skipped: true` (when `totalOverflowMode == "sentinel"`).
   - **Mode 2B (Bounded chunked pushdown + k-way merge — when `250 < len(SortedIDs) <= 2000`, `tenantField == ""`, and `reqPage * reqPerPage <= 200`)**:
     - Partition `SortedIDs` into `<= 10` chunks of `200`, execute up to 4 concurrent `GET`s with `perPage = reqPage * reqPerPage`, `sort = <clientSort>`, `skipTotal = 1`, and perform an in-memory k-way merge over the `allowedFields` sort key. Work stays strictly `O(N)` regardless of upstream table size.
   - **Freshness re-check**: Verify `learner.IsFresh(MaxStaleness)` before flushing the assembled response (avoiding the old 5-second remote receipt expiry cliff).

### 6.3 In-Process `ResponseAuthorization` (`?expand=...`)

- Runs in-process on the *same pinned `AppliedSlot`* used for the list scope decision (**< 100 µs**, no second network/Raft round-trip).
- Root items are verified in `O(1)` against `ScopeSnapshot.IDSet` (or `ContainerAllowed`).
- Expanded child references are deduplicated by `(ResourceType, ActionID, ID)` and checked in 1 SQLite query via `idx_pap_resource_check`.
- If `unauthorizedPolicy == "omit"`, unauthorized child objects are stripped from `record[expansionField][rel]` before serializing the response; if `"deny"`, returns `403`.

---

## 7. Phased Implementation & Verification Plan

### Phase 1: In-Process `pkg/pdp` + Fast Path (Zero Catalog Changes Required)
- **`grant`**:
  1. Add `idx_pap_scope_scan`, `idx_pap_resource_check`, and `idx_role_bindings_org_scope` (+ update `docs/database-schema.md`).
  2. Fix `decodeProjectedCatalog` (`ResponseResources`), implement `RecordScope` & `ResponseAuthorization` in `PartitionPDP`, add `ScopeSnapshot` + JWT digest cache, export typed in-process helpers in `pkg/pdp`.
  3. Refactor voter `authorizedRecordScope` to single-query lookup and deduplicate `responseDecision`.
- **`exposure`**:
  1. Embed `pkg/pdp` in-process backend.
  2. Decouple client filter clause limit (`64`) from `MaxIDs` and emit compact `fexpr`.
- **Verification**: `-race` unit tests in `grant` and `exposure`; PocketBase list + `expand` E2E test with in-process `pkg/pdp`; benchmark comparing voter vs in-process `pkg/pdp` latency.

### Phase 2: Tier 0 (`containerScope`) + Tier 2 (`response_filter`) + `omit` Redaction
- **`grant` & `exposure`**:
  1. Add optional `containerScope`, `responseEnvelope`, `totalOverflowMode`, `unauthorizedPolicy: "omit"`, and `maxIds <= 250` / `maxRecords <= 2000` validation.
  2. Implement `FilterGrammar` interface and Tier 0 / Tier 1 / Tier 2 Adaptive List Executor in `exposure`.
  3. Implement single-pass `omit` redaction for `ResponseAuthorization`.
- **Verification**: E2E tests covering `0`, `50`, `250`, `1,000`, and `5,000` authorized records against PocketBase (verifying exact URL preservation, sort stability, zero existence-oracle leaks on `totalItems`, `containerScope` 0-ID pushdown, and `expand` `omit` redaction).
