# Rhiza v0.37.0 managed Operator (experimental Grant topology)

This document pins the earlier published .37 overlay/baseline, not the new
GuardOnly reference-service candidate. Current root/helper modules use candidate
`v0.37.1-0.20261214190634-3d9c1d205c12`; see the
[separate local candidate overlay](../deploy/overlays/rhiza-reference-candidate/README.md).
Do not mix its SQL credential/SDK contract with the published .37 reference host.

This is a **fresh-cluster**, opt-in overlay, not an in-place upgrade, production
qualification, or replacement for the existing direct-main/passive-learner
manifests. No existing data, archives, identities or client settings are migrated.

## Exact dependencies and changed contracts

- Baseline runtime and `scripts/replica-members-src`: Rhiza **v0.37.0**, source
  `c03e553dedb6b6449f1383c91fa756ee9ba75a14`; Go **1.27.5** minimum.
  Grant consumes pure-Go SQL, not Rust or `librhiza_ffi` archives. No native FFI
  release download is needed for Grant's CGO-disabled build.
- Operator **and** profile `InitImage`:
  `ghcr.io/mrchypark/rhiza-operator:v0.37.0@sha256:3f24f866052fb7301ac399cae826cc51d518a02bbdbc398a533c6814b5c1a5a6`.
  Live GHCR manifest verification found linux/arm64
  `sha256:a6d87c0124ff158701823fb2a8c16cea5c3ccba4b903f58d5910d99e8306547d`
  and linux/amd64
  `sha256:26f66fb433388e19b17ee64d32bcbfd28582e255ca38d8d6fc145638134cb0a4`.
  These are published image references, not proof that Grant ran on both platforms.
  The arm64 image configuration reports entrypoint `rhiza-operator`, UID/GID
  `65532:65532`, version `0.37.0` and OCI revision
  `c03e553dedb6b6449f1383c91fa756ee9ba75a14`, matching the release source pin.
- The vendored `crds.yaml` is the exact v0.37.0
  [cluster CRD](https://github.com/mrchypark/rhiza/blob/v0.37.0/deploy/operator/cluster-crd.yaml)
  followed by the [recovery CRD](https://github.com/mrchypark/rhiza/blob/v0.37.0/deploy/operator/crd.yaml).
  v1alpha2 only; `.31` replaced `voterCount` with required `replicas` (3–64).
  No v1alpha1 adoption, old RhizaFence, or schema conversion is included.
- `.28` changed Graph storage (LatticeDB Go .17); `.29` added namespace/profile
  selection; `.30` added explicit managed Async and workload controls; `.31`
  added PVC modes and the replicas contract; `.32–.33` added **offline** mode
  transitions; `.34–.35` added reference-host-only guarded DR; `.36` added managed
  KV/Graph; `.37` unified managed/direct startup. Grant's canonical SQL tables,
  keys, relationships and migrations are unchanged by this upgrade.

See the [v0.37 release](https://github.com/mrchypark/rhiza/releases/tag/v0.37.0)
and [operator guide](https://github.com/mrchypark/rhiza/blob/v0.37.0/docs/operator-guide-ko.md).

## Supported startup and SQL boundary

`deploy/overlays/rhiza-operator` creates a new managed `RhizaCluster/grant`,
three voter Pods through the controller, namespace-local operator/Host RBAC,
and a business-only `grant:80 → 8080` Service. It does not create the managed
Deployment itself. Render/install in a dedicated namespace; CRDs are global
platform resources and must not be overwritten or deleted without ownership review.

The immutable namespace-local `grant-runtime` Secret must have `runtime.json`,
based on [runtime.example.json](../deploy/overlays/rhiza-operator/runtime.example.json).
Keep `EmbeddedRuntime: true`, matching protocol/evidence
`rhiza-managed-request-append-only/v1`, pinned `InitImage`, `PeerPort: 8100`,
and **BeforeAck from genesis**. Replace all storage placeholders privately;
use a fresh bucket/prefix and conditional-update-capable object store.
Do not apply the example JSON as credentials. No Secret values belong in Git.

`grant-business` supplies `master`, `app`, `oidc-client-id`, `oidc-client-secret`.
Select the actual human authentication provider through a private CR environment
override; the defaults do not deploy an IdP. Replace `grant:local` in the CR with
the built and tested immutable Grant image. The operator injects managed Pod/CR
identity, init handoffs, runtime profile and writable `/var/lib/rhiza` and `/tmp`.
Its workload API has no `envFrom`; use explicit supported `env/valueFrom` entries.
It reserves `/tmp`; do not add a second mount there. The Grant image supports the
operator's UID/GID 65532 because its managed files live on those provided volumes.

Grant calls `managedruntime.OpenAppFromEnvironment` and managed `Migrate` before
serving business traffic. Query, Execute, Migrate, authorization snapshot fences,
batch/record-scope reads and optional private SQL transport use **one managed
SQL interface**. It never unwraps the Host into a raw database. Managed migration
and mutations do not receive Grant's outer direct-mode retry: uncertain outcomes
are not resubmitted. The Host owns startup admission and replacement handling.

`RHIZA_APP_MODE=managed` requires complete injected identity. Direct topology
aliases, remote fallback, direct restore and native Operator listener settings
are rejected. Explicit `RHIZA_APP_MODE=direct` uses upstream's strict environment
or fixed PVC JSON parser; a PVC file rejects learners and dynamic membership.
Managed identity can never fall back to a direct writer. Existing Grant direct
configuration remains separate and unchanged; it does not implicitly opt into
managed startup just because the SDK was updated.

## Private transport and additional passive learner: distinct contracts

Managed main may explicitly set `GRANT_RUNTIME_BIND_ADDR`, a distinct >=32-byte
`GRANT_REMOTE_API_SECRET`, and a separate >=32-byte `GRANT_READ_FENCE_KEY`.
These are Grant private transport/security settings, not engine topology aliases.
The existing authenticated `RuntimeHandler` and `/read-fence` route through the
same managed SQL engine; the fence credential does not authorize SQL writes.
The overlay does not expose this transport by default. If used, add a private
Service and narrow NetworkPolicy; never expose it through the public Service.

**This does not make the current passive learner compatible with managed main.**
Rhiza v0.37 `OpenLearner` uses legacy materializer policy 7 and default peer ALPN,
whereas managed append-only SQL uses policy 9 and generation/bootstrap-bound ALPN.
`ReplicaConfig` exposes no managed profile. The lower-level
`network.NewLearnerTransportForManagedProfile` alone does not configure the
certified history, materializer and archive identity. Managed repair learners
wait for promotion and are not a permanent non-voting reader mode.
No unsafe protocol downgrade or copied profile is introduced here.
Thus **managed-main + additional passive Grant learner is unsupported** in this
candidate. Existing **direct 3-HA-main + passive learner** remains the intended
separate topology and needs its own current-version execution evidence. Historical
single-voter/learner results must not be relabelled as managed or 3-voter results.
The missing profile-aware permanent managed reader API is tracked by
[Rhiza #454](https://github.com/mrchypark/rhiza/issues/454). An open issue is not
an available feature or a passing test.

## Durability is not generation fencing

`automaticRecovery: "OFF"`, **no GuardOnly profile**, is deliberate.
[Upstream guard validation](https://github.com/mrchypark/rhiza/blob/v0.37.0/pkg/operator/guard_profile.go)
rejects `EmbeddedRuntime` outright and also requires a single exact reference
writer image with no custom command/args/environment. The
[guarded recovery guide](https://github.com/mrchypark/rhiza/blob/v0.37.0/docs/guarded-before-ack-recovery.md)
explicitly excludes embedded runtimes. Therefore this Grant overlay supports
plain managed bootstrap/healthy-quorum repair only, **not** guarded generation
switch, stale-writer generation fencing or lossless disaster recovery. Manual
recovery annotations do not bypass those gates. Pod deletion or Service switching
alone is not proof of fencing, data recovery or propagation.

BeforeAck means publication before acknowledgement; it is not an old-writer
fence. Async guarded recovery requires explicit `allowDataLoss` and may lose an
unbounded unpublished acknowledged suffix. This candidate does not select Async,
map old Async installations to BeforeAck, or enable guarded DR on existing data.
Do not test irreversible sealing on unsupported Grant profiles. Quorum loss
must remain unavailable/fail-closed, not silently start a new writer generation.
Embedded custom-host generation recovery is tracked by
[Rhiza #453](https://github.com/mrchypark/rhiza/issues/453); it is not implemented
or released as part of this Grant work.

## Reproducible local checks and Kiri handoff

```sh
CGO_ENABLED=0 go build -mod=readonly ./cmd/grant
go test -mod=readonly ./...
go test -mod=readonly -race ./...
go vet -mod=readonly ./...
(cd scripts/replica-members-src && go test -mod=readonly ./... && go vet -mod=readonly ./...)
sh scripts/verify-rhiza-deployment.sh
sh scripts/verify-docs.sh
kubectl kustomize deploy/overlays/rhiza-operator
```

`TestManagedOverlayMatchesPinnedOperatorAPI` decodes the CR/profile and builds the
Pod using **the exact upstream public API**, including rejection of embedded
GuardOnly. `TestManagedSQLRoutingAndUncertainOutcome` uses a gated real **Local**
SQL engine to verify routing, private authentication and no outer retry; it is
**not** a real managed Host/Kubernetes or generation-fencing integration test.

The separate Kiri worker must use `kubectl --context=kiri`, an owned disposable
namespace and private credentials/config outside the repository. Record source
and image hashes, CR UID/owner UID, actual certified voter roster, bootstrap,
strong write/readback, allow/deny/revoke, healthy-quorum replacement, quorum-loss
failure and exact cleanup. Use local VersityGW only; no production or live cloud.
Keep direct 3-voter+passive-learner results separate from managed results.
Cluster-scoped prerequisites may already be shared: inspect ownership first;
never delete pre-existing CRDs or another session's resources. Retain sanitized
failure evidence and report every skipped/unavailable test. A cluster run must
be documented with its actual commands/artifact pin before being called complete.
No cluster execution is implied by these render/unit checks.

The separate direct topology fixture is explicitly opt-in:

```sh
# Only an owned loopback Floci S3 endpoint, never a production/cloud endpoint.
GRANT_DIRECT_HA_S3_ENDPOINT=http://127.0.0.1:REPLACE_PORT \
  go test -mod=readonly ./internal/grant -run '^TestDirectThreeVoterPassiveLearner$' -count=1 -v
```

It creates three in-process QUIC voters and a real passive learner with a new
random SDK-provisioned bucket; it verifies allow, read-only enforcement,
cross-voter policy propagation, revoke and fence-loss fail-closed. It closes
owned engines/listeners and verifies bucket deletion. It never owns/stops an
externally supplied port-forward. Without the variable it skips explicitly;
default-suite success alone is not direct HA coverage. Sample ACK-to-observation
timing includes setup/strong-read work and is not a latency benchmark or SLO.
