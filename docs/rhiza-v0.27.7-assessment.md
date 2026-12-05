# Rhiza v0.27.7 Grant candidate assessment

Assessment date: 2026-12-05. Grant only; no publication or deployment authorization.
The isolated candidate starts from fetched `origin/main`
`4400591122f0b3d09c323ef33316fe963fa61ea6`.

## Artifact gate before changing the candidate

The [annotated tag](https://api.github.com/repos/mrchypark/rhiza/git/tags/1e5db1e0796bfddfd77ff7a476c3e8521a49c028),
[Go proxy metadata](https://proxy.golang.org/github.com/mrchypark/rhiza/@v/v0.27.7.info),
and `go mod download -json github.com/mrchypark/rhiza@v0.27.7` agree on source
`51d23e3a95febb06990c7b59d023a6400bb869cc`. The annotated tag object is
`1e5db1e0796bfddfd77ff7a476c3e8521a49c028`; GitHub reports it unsigned.
The [release](https://github.com/mrchypark/rhiza/releases/tag/v0.27.7) was published
2026-12-04T12:20:38Z. No moving branch or `latest` tag was used as source authority.

| Artifact | Required for Grant | Assessment |
| --- | --- | --- |
| `github.com/mrchypark/rhiza@v0.27.7` Go module | Yes: embedded runtime, multicall member helper, separate cached member-helper module | Downloaded exact module; origin and sums verified before updating either module. |
| Go dependency closure in each `go.mod` / `go.sum` | Yes | Only Rhiza and `github.com/mrchypark/latticedb-go` selections change. Both complete module graphs are recorded and verified. Existing Go dependencies include SQLite's WASM module; no separately fetched native Rhiza library is required. |
| `github.com/mrchypark/latticedb-go@v0.16.1` | Yes: Rhiza's new transitive requirement, previously v0.13.0 | Downloaded before changing pins; origin `a6b156255f28022985e5bf9458b88eea43815da2`, ref `refs/tags/v0.16.1`. |
| Go 1.27.4 | Yes | Installed `go1.27.4 darwin/arm64`; runtime, helper and Docker builder retain this version. |
| Grant-owned `grant`, `grant-admin`, `replica-members`, and `restore-local-storage` entrypoint | Yes for the corresponding runtime/overlay | Built from Grant source. Docker packages the admin and member tools as symlinks to `grant`; the restore command is a Grant subcommand, not an upstream init image. |
| Rhiza Operator v0.27.7 image | Optional HA recovery integration; unused by single-node Local/no-PVC | Registry index bytes and both Linux image configs verified below. Not adopted; Grant's legacy optional overlay still pins v0.19.0 and its controller/runtime combination remains unqualified. |
| `rhizadb` Rust crate 0.27.7 | No | Grant has no Rust build path. Release reports publication; direct crates.io metadata access returned HTTP 403 here, so crate bytes/non-yanked state were not independently verified. |
| Four `librhiza_ffi` native archives and four checksum sidecars | No | Exact release-asset names and published digests inventoried below. Not downloaded, linked or executed by Grant. |
| Rhiza HTTP service/client or standalone server image | No | Grant uses the embedded Go API, not the optional upstream HTTP client. |
| New Grant OCI image | Required for a future deployment, not for source assessment | Not built, published or qualified here. Historical overlay image pins are preserved; they do not contain this candidate. |

Required module content checksums (Go `h1` tree hashes, not ZIP SHA256):

```text
github.com/mrchypark/rhiza v0.27.7 h1:nnaKwf+s82pN/DNunmZxa4FDvWZ1fa12YNZFs05os9Y=
github.com/mrchypark/rhiza v0.27.7/go.mod h1:xRhPNrHNNORKH5lDShYbptcNK82C0B/eAGD0ia9jVSw=
github.com/mrchypark/latticedb-go v0.16.1 h1:3OakFuzpBPuMlGWpPHAeL8Gr4kFwGAbmjEI6JHu37QU=
github.com/mrchypark/latticedb-go v0.16.1/go.mod h1:0lE7Ig+DYuVRHocNZLNlvAmIEq3xvyJQXIfh83CbHkM=
```

The downloaded Rhiza module ZIP SHA256 is
`11ae29b91e6420ea4a28ae7548b06767192eea743055598d40fffe820e011edb`.
The public checksum database lookup agrees with the Rhiza `h1` values, and Go
module verification checks the locally downloaded dependency contents.

## Optional artifact provenance

The public registry's `ghcr.io/mrchypark/rhiza-operator:v0.27.7` index body hashes to
`sha256:894e055e6b56f14dbbe738a9fb1ad872e62f83d47339d8e08757802436f9731e`.
Its Linux manifests are:

| Platform | Manifest digest |
| --- | --- |
| linux/amd64 | `sha256:928e5d65b5726182e10660b4b2da94bcf87688a64e726f621f0af7b297cb423e` |
| linux/arm64 | `sha256:9c5ec91c388f9f1bd042b6e70fede59c263fde62de25d9d020a8e6037dc301a6` |

Both image configs label source `https://github.com/mrchypark/rhiza`, version
`0.27.7`, and revision `51d23e3a95febb06990c7b59d023a6400bb869cc`.
Two attestation descriptors are present. Attestation payloads, external signature
trust and controller execution were not verified; manifest availability alone
qualifies neither Grant's vendored CRDs nor recovery/fencing behavior.

[GitHub release asset metadata](https://api.github.com/repos/mrchypark/rhiza/releases/tags/v0.27.7)
contains these unused archives; values below are published SHA256 digests, not
locally recomputed archive hashes:

| Archive | Bytes | Published SHA256 |
| --- | ---: | --- |
| `librhiza_ffi-0.27.7-aarch64-apple-darwin.a` | 79,291,240 | `80fedc14bb98857af1d6549c96fd64607c46d695afca4e6ef6336ff5b13aae6f` |
| `librhiza_ffi-0.27.7-aarch64-unknown-linux-gnu.a` | 98,118,624 | `904cd3be64fbabc30cf5e8547c0e884881839be63d7c28e15cc1f74a5edf76ff` |
| `librhiza_ffi-0.27.7-x86_64-apple-darwin.a` | 75,158,720 | `c7d3bc95f2e2e16dfd4c5c86ce4734b89f0f953dfbc59f530638cb01353f0521` |
| `librhiza_ffi-0.27.7-x86_64-unknown-linux-gnu.a` | 85,433,488 | `e7d0db235598805b06a1455331df812521e55ec1adc23bf3a99efbdfaa557ff2` |

Each archive has a corresponding `.a.sha256` sidecar. The release reports Rust
crate SHA256 `841e604480dac1a6954f118daba898102738b2ee7f5a6aa61efd0efc35c07371`;
that is supplier evidence, not a local crate verification.

## Grant impact and scope

The exact [v0.27.6 to v0.27.7 source comparison](https://github.com/mrchypark/rhiza/compare/v0.27.6...v0.27.7)
is one commit beyond `07da163b72ab81c3d7e2199e3cdc930210a08155`.
Relevant reviewed changes include SQL snapshot cancellation/error mapping and
cleanup order, proposal-context ownership, Local owner error aggregation, and
LatticeDB Go's dependency update. Upstream Graph/prune measurements are not Grant
performance or RSS evidence. The release describes public contracts as retained;
this assessment checks Grant's consumers and fresh candidate behavior only.

The candidate changes runtime/helper module pins and sums, updates current-source
version references, and records this assessment. Grant SQL tables, migrations,
canonical schema, runtime configuration, image pins and optional CRDs are unchanged.
The database schema guide records the new selected dependency versions.

Use fresh data directories and independent archive namespaces. These tests do not
qualify old-store adoption, retained v0.27.6 archives, mixed peers, downgrade or an
in-place production migration. No compatibility implementation was added.

## Verification

The first candidate commit, `93913ae11c405ec4f6b4355d87a0565a09511ae3`, recorded
long-running checks as pending so native CI could start independently. The results
below update that snapshot; runtime/helper contents have not changed since it.
All commands run from the isolated Grant checkout unless otherwise shown.
Local recovery uses owned temporary directories and independent filesystem
archives; it is not remote DR.

| Command / check | Result |
| --- | --- |
| `go mod download -json github.com/mrchypark/rhiza@v0.27.7` and LatticeDB Go v0.16.1 download | PASS: exact origins and sums recorded above. |
| `go mod verify` in root and `scripts/replica-members-src` | PASS: all modules verified in both. |
| `go vet ./...` in root and `scripts/replica-members-src` | PASS in both. |
| `go mod tidy -diff` in both modules | PASS: no module drift. |
| `CGO_ENABLED=0 go list -deps -json ./cmd/grant` | PASS: no selected Cgo files; does not prove container execution. |
| `go test -race -count=1 -v -timeout=15m ./...` | PASS: 381 top-level tests passed, 7 skipped, 0 failed; no race warning. `internal/grant` 528.995s, `internal/api` 211.117s, `cmd/grant` 41.856s. |
| `go test -race -count=1 -v ./internal/grant -run '^(TestRestoreLocalStorage.*\|TestServiceLocalArchiveTotalLoss)$' -timeout=5m` | PASS: dedicated Local recovery run, 18.005s. Started while the full suite's completion was still pending; neither run was interrupted. |
| `(cd scripts/replica-members-src && go test -race -count=1 -v ./...)` | PASS: `grant.local/replica-members`, 2.511s. |
| `CGO_ENABLED=0 go build ./...` | PASS on darwin/arm64. |
| `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o ../runtime-build/grant-linux-amd64 ./cmd/grant` | PASS: statically linked ELF, expected Rhiza/LatticeDB versions in `go version -m`. |
| `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o ../runtime-build/grant-linux-arm64 ./cmd/grant` | PASS: statically linked ELF, same expected module versions. Cross-compilation does not establish native execution. |
| `sh scripts/verify-standalone-deployment.sh` | PASS: rendered configuration and restore CLI checks. |
| `sh scripts/verify-standalone-nopvc-deployment.sh` | PASS: synthetic remote-S3 configuration, async/before-ack preservation, missing/invalid durability and storage rejection, local filesystem/endpoint overrides. `TestNoPVCProvidedConfig` SKIPPED because no actual Secret file was supplied. |
| `sh scripts/verify-rhiza-deployment.sh` and `sh scripts/verify-runtime-tools.sh` | PASS: rendered manifests and packaging checks; no cluster execution. |
| `sh scripts/verify-docs.sh` and `git diff --check` | PASS: local links/schema inventory and whitespace. |
| Host multicall/cached member-helper agreement and token-redaction smoke | PASS: `CGO_ENABLED=0 go build -trimpath -o ../runtime-build/grant ./cmd/grant`, invoke its `replica-members` symlink and `scripts/replica-members` on the same synthetic stdin; byte-identical output, 32-byte public key, no private token, malformed input rejected. |
| `sh scripts/verify-go-container.sh` | UNVERIFIED, exit 1 at preflight: requires native AMD64 Docker daemon. |
| `sh scripts/verify-standalone-container.sh` | UNVERIFIED, exit 1 at preflight: same architecture restriction. |
| `sh scripts/verify-independent-object-dr.sh` | UNVERIFIED, exit 1 before fixtures: Kiri context fails the native-daemon ownership allowlist. All S3/GCS/Azure provider contracts and recovery executions remain unqualified. |

Docker reports context `kiri`, Kiri 0.3.0 / Engine 27.5.1, Linux arm64 (`aarch64`).
The native checks were not bypassed or substituted with emulation. No containers
or volumes were created by those rejected checks. No live cloud, Kubernetes
cluster, fencing, HA recovery, Chaos Mesh, old-state migration or production
operation was attempted. No Grant image was published.

The seven root skips are `TestGrantAdminBrowserPreview`,
`TestExposureOrganizationContextE2E`, `TestPrincipalExposureNativePDP`,
`TestPrincipalExposureProcess`, `TestIndependentObjectDRHelper`,
`TestIndependentObjectDR`, and `TestSingleVoterRestoreObjectAdapters`.
They require optional preview, other-project artifacts, or explicitly enabled
native-Docker fixtures. Skips are not passes; no other project was opened to
supply them. The no-PVC actual-Secret skip is additional to this root-suite count.

Local recovery passed both `TestServiceLocalArchiveTotalLoss` (6.58s) and
`TestRestoreLocalStorageAuthorityContinuity` (13.89s): each deletes the entire
owned data directory twice while retaining the independent filesystem archive,
checks ownership revision and allow/deny behavior, and writes/reads new state.
`TestRestoreLocalStorageNoGrantSQL` passed for async and before-ack; rejection,
cancellation and evidence-preservation tests also passed. The CLI entrypoint
passed in the root race suite (32.56s). These are clean-close filesystem recovery
results, not SIGKILL, remote-provider recovery, partition fencing or an async
zero-loss guarantee.

Build jobs crossed the first candidate commit. The host and AMD64 metadata record
base `4400591` with `vcs.modified=true`; ARM64 records clean `93913ae`. The module
versions and evaluated runtime/helper files match the candidate in all three.
These are local build checks, not published-image provenance.

The worktree is `/private/tmp/grant-rhiza-v0277.U4q42v/checkout`, branch
`feature/rhiza-v0.27.7-assessment`. Logs and artifact metadata are retained beside
it in `/private/tmp/grant-rhiza-v0277.U4q42v/evidence`. The original Grant checkout
and other worktrees are preserved. Owned build binaries, synthetic member input,
symlinks and the task-specific helper cache were removed after recording hashes
and metadata; absence was verified. All launched verification commands exited.
The recorded root Go/test processes and its temporary Go build directory are
absent; Go tests completed their owned temporary-data cleanup. No containers or
volumes were created by the rejected native checks. Retaining the worktree and
evidence is intentional. No shared Yeoul database was modified; the checked
continuity was historical context, and this candidate's evidence stays with Grant.

The required Go artifacts and Grant consumers pass this local source assessment.
The candidate is committed for review, not merged or released. Native AMD64
image execution, all three provider contracts/DR, actual deployment credentials,
and operational fencing remain separate qualification requirements; historical
images and upstream release checks do not satisfy them.
