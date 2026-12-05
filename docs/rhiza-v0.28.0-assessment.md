# Grant assessment: Rhiza v0.28.0

2026-12-05; Grant-only greenfield source candidate. Worktree:
`/private/tmp/grant-rhiza-v0280.wh8Mn8/checkout`, branch
`feature/rhiza-v0.28.0-assessment`, from freshly fetched `origin/main`
`4400591122f0b3d09c323ef33316fe963fa61ea6` (Rhiza v0.27.6).
[PR39](https://github.com/mrchypark/grant/pull/39) is separately open at
`27fa11b9f9b2b9d69816b7d41c05eacc03f47286`; it and the original checkout are
preserved. This candidate uses current main directly; no PR39 files were copied.
Current AGENTS.md and Yeoul preflight were checked. Retrieved memory supplies
historical recovery context, not v0.28.0 qualification or production authority.

## Required artifacts: verified before pin updates

The [annotated tag object](https://api.github.com/repos/mrchypark/rhiza/git/tags/757e141ce4734ba677f0fd89aa9d2348a2598bdd)
is `757e141ce4734ba677f0fd89aa9d2348a2598bdd`, targeting
`e37e70f0a5011bd258f1fe7e9402e5a3e374854e`. GitHub reports it unsigned.
`go mod download -json github.com/mrchypark/rhiza@v0.28.0` and the
[Go proxy](https://proxy.golang.org/github.com/mrchypark/rhiza/@v/v0.28.0.info)
resolve that same exact commit and `refs/tags/v0.28.0`. The public checksum database
agrees with the Rhiza sums. Neither `main` nor `latest` supplied source authority.

| Artifact | Required? | Provenance / use |
| --- | --- | --- |
| Rhiza Go module v0.28.0 | Yes | Exact source above; embedded Grant runtime and both member-helper consumers. |
| LatticeDB Go v0.17.0 | Yes, transitive | `go mod download -json` origin `1fc98d9526e2c91e7f8889d574b19ea237819f3d`, ref `refs/tags/v0.17.0`. |
| Remaining Go module closure | Yes | Root/helper `go.mod` and `go.sum`; only Rhiza and LatticeDB selections change. Existing SQLite WASM dependency is included; no separate native Rhiza library is required. |
| Go toolchain | Yes | Installed Go 1.27.4 darwin/arm64. Rhiza/root/helper require 1.27.4; LatticeDB declares Go 1.27 with toolchain 1.27.1. Grant Docker builder remains Go 1.27.4. No toolchain update is needed. |
| Grant executable and tools | Yes for corresponding profile | Grant builds its own server, admin/member multicall tools and `restore-local-storage` subcommand. No upstream init image is required. Container tools are symlinks to Grant; the host member launcher uses `scripts/replica-members-src`. |
| New Grant OCI image | Future deployment prerequisite | No candidate image publication or deployment qualification in this task. Historical image pins remain historical. |

```text
github.com/mrchypark/rhiza v0.28.0 h1:orVRyyN1O2XMvkqmaCRmXZEnLRyoSCVE94DXlkLKRdo=
github.com/mrchypark/rhiza v0.28.0/go.mod h1:USsyKNozfdR8dvhkyBMtndjy7zZKSfeBgzoouAvw5lY=
github.com/mrchypark/latticedb-go v0.17.0 h1:rImzfYMYGuFG5DqaNJZCuPUxWA+WE8e13C0iIxrRgUE=
github.com/mrchypark/latticedb-go v0.17.0/go.mod h1:0lE7Ig+DYuVRHocNZLNlvAmIEq3xvyJQXIfh83CbHkM=
```

Downloaded module ZIP SHA256:
Rhiza `096fc6d2b6306c231a4bc5ff0cf2b1630539fac89be9ae7d32cf50dace59fa8b`;
LatticeDB `d7c9b3edaf6a08d9a66526ed839150032f80ba3aa40c5b5ab8d46ea82a3b7346`.
Go `h1` content-tree hashes above are distinct from these ZIP hashes.

## API, transitive and format impact

The exact [v0.27.7 to v0.28.0 comparison](https://github.com/mrchypark/rhiza/compare/v0.27.7...v0.28.0)
contains no non-test Go product-file change. Its `go.mod` changes only LatticeDB
v0.16.1 to v0.17.0; tests, release references and workflow changes also appear.
Against this candidate's actual main baseline v0.27.6, selected LatticeDB changes
v0.13.0 to v0.17.0, and the v0.27.7 context/cancellation/Local-owner fixes are
included. This is not a candidate layered over PR39.

Grant calls Rhiza's embedded SQL, migration, replica and member APIs; no direct
GraphExecute/GraphQuery or LatticeDB caller was found in Grant runtime/helper
source. This does not make native files interchangeable. LatticeDB v0.17.0 writes
Graph page-catalog record kinds 8/9; v0.16.1 accepts only 3/7 and rejects the new
catalog. The [upstream format fixture](https://github.com/mrchypark/rhiza/blob/v0.28.0/pkg/materializer/graph_sdk_format_test.go)
checks read-only and writable old-binary rejection with unchanged file hashes.
Its separate old-binary snapshot read probe is not a downgrade or write-resumption
contract. Rhiza policy markers do not establish SDK-native file compatibility.
Those are reviewed supplier/source findings, not legacy tests executed by Grant.

Use new data directories and independent archive namespaces. Only same-candidate
recovery is tested. Old-store/archive reuse, downgrade, rolling or mixed peers,
legacy migration and production operations are outside scope. Grant tables,
canonical keys, DDL and migrations do not change. Current schema/runtime/recovery
guides record the new versions and format boundary. Upstream Graph benchmarks
are not evidence of Grant throughput, CPU or RSS improvement.

## Optional artifacts and stale release wording

The [release](https://github.com/mrchypark/rhiza/releases/tag/v0.28.0), published
2026-12-05T06:23:46Z, still says Operator/native publication is planned after
release. Actual [release asset metadata](https://api.github.com/repos/mrchypark/rhiza/releases/tags/v0.28.0)
already lists four archives and four checksum sidecars. Registry retrieval also
succeeds. Thus the prose is stale about availability; availability is not native
execution or signature-trust verification.

The optional `ghcr.io/mrchypark/rhiza-operator:v0.28.0` index bytes hash to
`sha256:616adf190cc053360f7a6acf0fff629eb4cd47699fcf002b30d13b6a57c74385`.
Both platform manifest/config content digests were recomputed and matched.

| Platform | Manifest digest |
| --- | --- |
| linux/amd64 | `sha256:04479739df593c1d3b3b1094bcb1a035ad96a81848528b7ed8c811fb4520b9bb` |
| linux/arm64 | `sha256:f6a16d71bc3d6fbe64b84230aa2b23ddbb6ce8b52f94ff54e7e91983ab2ad031` |

Both configs label revision `e37e70f0a5011bd258f1fe7e9402e5a3e374854e`, version
`0.28.0`, and source `https://github.com/mrchypark/rhiza`. Two attestation descriptors
are present; attestation payload/signature trust and controller execution were not
verified. The Operator is optional and unused by single-node Local/no-PVC. Grant's
legacy optional v0.19.0 controller/CRDs remain unchanged and unqualified with this
runtime; no automatic controller upgrade is inferred.

These unused FFI archives are inventoried by published metadata only; bytes were
not downloaded or linked. Each has a corresponding `.a.sha256` sidecar.

| Archive suffix after `librhiza_ffi-0.28.0-` | Bytes | Published SHA256 |
| --- | ---: | --- |
| `aarch64-apple-darwin.a` | 79,328,096 | `ba9b16aa0a81d3a2b636b3284e0008273b6e0cb5c1f7b572bff799f7ca73c8c3` |
| `aarch64-unknown-linux-gnu.a` | 98,139,480 | `e815e2ba5fe05a496d5d5ffefdae1a0f6f89816993249e6025b98eb459db90b6` |
| `x86_64-apple-darwin.a` | 75,213,784 | `006e3fb69a95f84302cbf85d4e8fe22296b7140e4169f945f29dd957cca2d202` |
| `x86_64-unknown-linux-gnu.a` | 85,493,640 | `278bfa0d67cf4230255f9b697d9058dea4596533ad060ad417e18a350f1fb4ab` |

Rust `rhizadb` 0.28.0 is unused by Grant. The release reports 9,918,041 bytes and
SHA256 `d5564c4906fcd4bcf5f3ae22371e2dfe997e5552cc1c68137a5d329f9da6a32f`;
crate bytes and registry state were not independently verified here. The optional
upstream HTTP service/client and Rust/native artifacts are not adopted.

## Verification status at first candidate commit

Required artifact identity checks finished before updating either module. This
first commit permits independent native CI while local checks continue. Pending
checks are not passes; final results will be a documentation follow-up commit.

| Check | Initial status |
| --- | --- |
| Exact tag/module/dependency origins and sums | PASS, recorded above. |
| Repeated Local recovery `go test -race -json -count=2 ./internal/grant -run '^(TestRestoreLocalStorage.*\|TestServiceLocalArchiveTotalLoss)$' -timeout=5m` | RUNNING. Each authority/service test loses its complete owned data directory twice per repetition. |
| Root `go test -race -json -count=1 -timeout=15m ./...` | QUEUED after targeted Local tests. |
| Helper race/vet/module verification/tidy | RUNNING in `scripts/replica-members-src`. |
| CGO-disabled host/Linux AMD64/ARM64 builds and host helper contract | QUEUED. |
| Root vet/module verification/tidy; standalone/no-PVC/render/tool/docs checks | QUEUED. |
| `sh scripts/verify-go-container.sh` | UNVERIFIED: exit 1 at native AMD64 guard. |
| `sh scripts/verify-standalone-container.sh` | UNVERIFIED: exit 1 at native AMD64 guard. |
| `sh scripts/verify-independent-object-dr.sh` | UNVERIFIED: exit 1 at native-daemon ownership guard; S3/GCS/Azure contract and DR execution not run. |

Current platform is Go 1.27.4 darwin/arm64, Docker context `kiri`, Linux arm64
server. Native isolation guards were not bypassed; no provider fixtures,
containers or volumes were created. No cloud, cluster, production, other-project,
push, merge or release operation is part of this assessment. Logs and exact asset
metadata are retained at `/private/tmp/grant-rhiza-v0280.wh8Mn8/evidence`.
Test/build cleanup will be recorded when running verification finishes.
