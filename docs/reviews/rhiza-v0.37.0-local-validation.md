# Grant / Rhiza v0.37.0 local qualification

## Scope and provenance

Fresh Grant branch `feature/rhiza-v0370-kiri` from freshly fetched
`origin/main=4400591122f0b3d09c323ef33316fe963fa61ea6`.
Runtime and replica-members helper use Rhiza v0.37.0, source
`c03e553dedb6b6449f1383c91fa756ee9ba75a14`, Go 1.27.5.
No old data migration, production operation, upstream patch, push, merge or
release is part of this candidate. Existing checkout/worktrees were preserved.

Grant uses pure-Go SQL with CGO disabled, not Rust or FFI native archives.
The new [Operator overlay contract](../rhiza-operator.md) records the verified
published operator/init multiarchitecture index and per-platform digests,
v1alpha2 CRD provenance, BeforeAck and fresh immutable profile requirements.
Plain managed bootstrap is experimental for the intended Grant topology.
OFF disables DR; it does not install a generation guard.

Core V1 compiled successfully; independent review then found explicit-direct
private transport values were accepted but not loaded/validated. Core V2 fixes
that branch and adds ConfigFromEnv valid/default/shared/weak credential tests.
The final image must include V2. No product source changed after V2;
subsequent changes were test-only cleanup and documentation.

V2 `internal/grant/config.go` SHA-256:
`b4ba28fbc08cb7e6d819926ba57ee6f718264d74a27f6682718f6cd2eec05ba3`.
The implementation worker's Darwin/arm64 CGO-disabled binary SHA-256 is
`21b00d5e83f96706c231eb294ef21719183881ec7a06b158574fef9aa34f8f75`.
This is a local build, not a published/signed release or a Linux/Kiri image.

## Verification commands

```sh
CGO_ENABLED=0 go build -mod=readonly -trimpath ./cmd/grant
go test -mod=readonly ./...
go test -mod=readonly -race ./internal/grant -run 'TestManaged|TestDirectPVC' -count=1 -v
go vet -mod=readonly ./...
go mod verify
(cd scripts/replica-members-src && go test -mod=readonly ./... && go vet -mod=readonly ./...)
sh scripts/verify-rhiza-deployment.sh
sh scripts/verify-docs.sh
sh scripts/verify-ephemeral-k8s.sh static
sh -n scripts/verify-rhiza-deployment.sh
shellcheck scripts/verify-rhiza-deployment.sh
```

The full default suite skips environment-gated integration tests; a green result
does not imply coverage of those tests. The new direct three-voter fixture also
skips without `GRANT_DIRECT_HA_S3_ENDPOINT`, explaining that an owned loopback
S3 emulator is required. It never falls back to cloud or treats an unavailable
emulator as a pass. Managed routing unit tests use a gated real Local SQL engine,
not a real managed Host, IdP, generation seal or Kubernetes deployment.

## Actual direct 3-voter + passive learner execution

Command (replace the ephemeral port with the owned local endpoint):

```sh
GRANT_DIRECT_HA_S3_ENDPOINT=http://127.0.0.1:52941 \
  go test -mod=readonly ./internal/grant -run '^TestDirectThreeVoterPassiveLearner$' -count=1 -v
```

The S3 endpoint was an Euler-owned loopback forward to isolated Kiri Floci,
image `docker.io/floci/floci@sha256:8e4febf54c41f18b68d7970e81143fea68ed5f50c54688fae0f23a122587a7b5`.
The implementation worker created a new random disposable bucket via the real
MinIO SDK, three actual **in-process QUIC** direct voters and one actual native
passive learner. This is **not three Kubernetes voter Pods**, not managed
append-only replication, and not real Goauthy/Exposure/Patch Data integration.
The principal/policy is synthetic, based on the canonical bootstrap owner.

Initial execution passed allow, learner write rejection, cross-voter strong
policy propagation, revoke on the next fenced learner read and 503 after loss of
the private fence listener. Bootstrap ACK→first checked learner allow was
380.707334ms (includes learner setup); revoke ACK→first checked deny was
27.59025ms (includes three strong voter reads). These are single correctness
observations, not first-instant delivery measurement, performance benchmark,
maximum delay or latency SLO.

The fixture's earlier filesystem attempt failed with the upstream shared-storage
requirement, as expected; it was replaced with explicit S3 opt-in, not a relaxed
policy. Review then identified TempDir cleanup ordering; cleanup was changed to
function defers so every successfully opened voter closes even on partial startup
failure **before** any testing cleanup removes directories. Learner/HTTP close
before voters; bucket object deletion and bucket-absence verification follow.
The final corrected fixture **passed** in 4.11s: bootstrap ACK→first checked allow
709.895083ms including learner setup, revoke ACK→first checked deny 20.098209ms
including three strong voter reads. All three peer servers reported `active=0`
on close; bucket cleanup and absence verification completed without errors.
It never stopped the worker-owned forward. The earlier numbers above remain
separate historical samples, not the final corrected fixture's measurements.

## Independent review and hard gaps

Read-only reviewer checked managed config/SQL/fence paths: no raw Host unwrap or
managed mutation/migration outer retry. The explicit-direct configuration P2
was corrected as described above. Review is not execution evidence.

- [Rhiza #453](https://github.com/mrchypark/rhiza/issues/453): embedded custom-host
  guarded generation-switch recovery. v0.37 rejects `EmbeddedRuntime + GuardOnly`
  and custom reference-writer environment. Neither automatic nor manual guarded
  DR works around that gate. BeforeAck durability is not stale-writer fencing.
- [Rhiza #454](https://github.com/mrchypark/rhiza/issues/454): permanent managed
  profile-aware read-only replica API. Current OpenLearner has legacy policy/ALPN;
  managed append-only has profile/generation-bound policy/ALPN. Existing direct
  main/learner remains distinct; a lower-level transport constructor alone is
  not a supported replica/materializer bridge. No such bridge was invented here.
- Object-adapter S3/GCS/Azure full contracts, real cloud, load/performance, Chaos
  Mesh recovery, guarded lossless DR, production deployment and old-state
  compatibility are not established by these local checks. S3 fixture success
  alone does not establish GCS/Azure or cloud parity.
- Kiri image/Pod/HTTP/healthy-quorum replacement results belong to the separate
  [Euler execution report](../verification/rhiza-v0.37.0-kiri.md), which records
  its final image/source pin, commands, support boundaries and cleanup.
  No Kiri Chaos Mesh or quorum-loss fault-injection/recovery pass is claimed.

Nonsecret raw implementation evidence is retained outside Git under the owning
worktree's sibling `evidence/` directory; no private runtime/profile/credential
files are committed. Preserve failed-run evidence separately from passing logs.

## Final implementation-worker results

| Check | Result / scope |
| --- | --- |
| CGO-disabled final product build | PASS after explicit-direct fix (Core V2) |
| Full default suite after final fixture cleanup correction | PASS; `internal/grant` 132.622s; environment opt-ins skipped |
| Managed/direct-PVC config + routing race suite | PASS on final product/test definitions |
| Root vet / `go mod verify` | PASS / all modules verified |
| Replica-members helper tests and vet | PASS |
| Deployment render, doc/schema inventory, ephemeral static checks | PASS; no cluster mutation |
| Shell syntax and shellcheck for changed verification script | PASS |
| Explicit direct 3-voter + passive learner against Kiri Floci | PASS on corrected final fixture; host processes, not voter Pods |
| Full all-package race suite | Final default rerun PASS; `internal/grant` 282.980s; environment opt-ins skipped. The earlier full race failed on the initial filesystem HA fixture (`multi-node clusters require explicit shared object storage`), which was fixed; failed and passing logs remain separate |

Final source changes do not include a canonical SQL schema change. No existing
user data or live deployment was changed. The implementation worker started no
Kubernetes resources, Docker containers or port-forwards; the supplied S3 forward
remains Euler-owned. Corrected direct-fixture cleanup completed before directory
and bucket removal; all peer servers closed with zero active connections.
