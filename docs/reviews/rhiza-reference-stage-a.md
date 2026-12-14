# Reference SQL Stage A — candidate, local only

## Pin and scope

Both Go modules pin **candidate pseudoversion**
`v0.37.1-0.20261214190634-3d9c1d205c12`, origin
`3d9c1d205c126fc97ae61020a4a34172d32d752b`, Go1.27.5.
This is not a stable v0.37.1 release. `go mod download -json` verified origin
and module sum `h1:pcOx7t+ueL8kOkfmqXUoaAr6iWIG4IFRhft4SaouHJg=`.
There is no filesystem replace, alternate modfile, copied SDK or wire codec.
The owner-provided source archive was separately SHA256 verified:
`2c99f0771b61c69285c66246d55690e361452e6f5c6b7c0db46de97c390d6252`;
all paths were restricted to its `rhiza/` root and link/special entries rejected
before extraction into this Grant worktree's sibling evidence directory.
No other project's checkout was accessed.

The [candidate overlay](../../deploy/overlays/rhiza-reference-candidate/README.md)
is an explicit main Operator/local test mode: three official fixed reference
voters plus two stateless Grant HTTP clients using only a separate SQL token.
It is not the default or a replacement for data-side local learner + Exposure.
Direct/passive deployments remain separate; permanent managed passive readers
remain [#454](https://github.com/mrchypark/rhiza/issues/454).
GuardOnly's original bootstrap Pod UID/revision1 restriction is intentional;
its normal voter replacement loop is disabled. Do not combine a killed/replaced
source writer with a guarded-DR success claim. Published .37 normal replacement
and guarded candidate UID-preserving fault tests are different topologies.

## Integration and fixes

Grant owns domain SQL and APIs; Rhiza owns migration identity, admission,
durability, membership, generation seal/fencing and stable Service switching.
The adapter uses official `NewManagedBearer`, Query/Execute/Migrate/QueryBatch
and Close. There is no custom endpoint chooser, recovery controller, CAS logic,
admin fallback or direct Host unwrap. Client Close closes its connection pool,
not any remote host. Full official Migrate is the first SQL operation before
schema checks. Reference Execute/Migrate never use Grant's direct-native retry.
Original unknown/partial-plan errors are preserved. Migration status is a local
observation, not durable non-submission proof; restart/reconciliation remains an
explicit operational gate, not an automatic new-ID migration/write retry.

Reference decisions prepare detached immutable observations, all using actual
STRONG requests, and recheck their entire readset in one final official batch.
This is a domain hint comparison, not a long-lived read handle, client fence or
SQL engine. Every influencing identity, PEP, catalog, candidate, action and
tuple query (including empty results) must match. Changed/missing results,
read errors, conversion errors, write attempts, expiry and excess bounds fail
the complete decision. No LOCAL/prefer-strong fallback or AppliedSlot equality
is used. IdP/cache evidence and static API keys remain explicit request/config
trust inputs, not magically atomic SQL revocation evidence.

All90-tuple chunks are in that one batch. JSON input normalization feeds the
unchanged authorization predicates using two domain args per chunk; direct
VALUES SQL is unchanged. There is no multi-batch AND, truncation or silent
public-cap reduction. The selected199-ID/pagination contract is unchanged.
The actual SDK enforces64 SQLs, aggregate999 args,256KiB SQL,1MiB serialized
body,1MiB cells and a2s batch runtime. The older2MiB preparation bound is not a
wire compatibility guarantee; oversized rich inputs/catalogs can fail closed.

V2 ensures migration precedes preflight; V3 makes conversion errors sticky.
V4 closes two additional readset/time gaps:

- The whole platform-management mode/missing-PEP branch, actor authentication
  and application authorization are inside one scope with one pinned external
  identity. An identity remap cannot authorize B while returning actor A.
- Only domain-tagged authz/lookup time args are rebound to one fresh final
  validation instant. Matching candidate agreements expose a bounded effective
  ends-at deadline, checked again at return alongside actual configured PEP
  expiry. No policy write is needed to trigger expiry rejection. The agreement
  guard conservatively rejects an expired candidate binding even if another
  indefinite binding might allow; it never extends authority lifetime.

Final V4 product hashes:

| File | SHA256 |
| --- | --- |
| runtime.go | `198b8e48a9bb24f5627060a538599da50e753ea497b415daa41e811d9f5c69c0` |
| store_schema.go | `a356d115413bd1eb483d716745814410945b0fce7a85c9d516d2390fe06c3449` |
| reference_runtime.go | `fa296711efafa0a0ed35decac1bee197cdb61cd6def1b3e1015d8d35b267868d` |
| store_authz.go | `34ccdb359c31027cd2528c55012c5960a3c4f19b69dccbec795b4f3e70888789` |
| reference_read_plan.go | `56d23e4b62a857cb44c87152b200002e242cb94d1e566916705ff8a97ee38fa0` |
| service_management.go | `c296012afeb43f7299b824228f2b5c8e03a23b54a602cbcbd5c663875dd8bbf0` |

V5 adds one product-file correction after an actual whole-peer partition exposed
V4's SDK error-classification gap: both Grant clients failed closed but returned
HTTP500 (`all read endpoints unavailable`), while old reference SQL returned503
and HTTP/S3/API stayed reachable. That attempt is **not** a503 fault PASS.
`service_core.go` SHA256
`bc84e9a2432435bae35be67ed5e078e06e5ee4059dc7be055cf1fcdbfddfd4e1`
now recognizes official SDK ReadUnavailable/ReadRejected/OutcomeUnknown as503
after explicit local Grant errors. It does not replace the typed error, alter
unknown outcomes or replay any operation. All V4 product files above are unchanged.
The actual-SDK Query/QueryBatch/Execute/Migrate→shared API regression passes race
2.305s, checking503, exactly one request, retained sentinel and no token leak.
V5 product build, affected-package vet and the complete API package regression
also PASS (`internal/api`27.232s). The earlier full-root result is V4; no V5
full-root/all-package-race or candidate CI pass is inferred from it.
V5's rebuilt image and actual whole-partition retest remain separate execution
gates; V4's full suite/race and HTTP policy smoke are not relabeled as V5 faults.
Euler reports V5's rebuilt local ARM64 image config ID
`366afb3f804e1498778ec66129ec0702db42b0e02e5c5eb2171aa9f4aef3cf55`
and two Grant clients Ready, with all three guarded reference Pods unchanged.
Its new45s whole-partition case is distinct from the retained V4 failure.

## Implementation-worker verification

```sh
CGO_ENABLED=0 go build -mod=readonly -trimpath ./cmd/grant
go test -mod=readonly ./internal/grant -run '^TestReference' -count=1 -v
go test -mod=readonly -race ./internal/grant \
  -run '^TestReference|^TestUserAuthorizationScopeAndPolicy$|^TestLookupResourcesAndLearnerAuthz$' \
  -count=1 -v
go test -mod=readonly ./...
go vet -mod=readonly ./...
go mod verify
(cd scripts/replica-members-src && go test -mod=readonly ./... && go vet -mod=readonly ./...)
sh scripts/verify-docs.sh
sh scripts/verify-rhiza-deployment.sh
```

V4 build PASS; final focused normal PASS18.268s; focused race plus existing
direct/learner authz/lookup regression PASS47.766s; added precise mid-callback
A→B identity remap race PASS4.236s (both subjects independently authorized and
consented, so denial is coherence rather than missing replacement permission).
Vet/helper tests+vet/module verification/document/static deployment checks PASS.
Full default suite PASS: `internal/grant`133.527s, `internal/api`36.407s and
`cmd/grant`7.841s. Environment-gated integration tests skip by default. The
subsequently added explicit-mode/hybrid-rejection/default-preservation config
test separately passed race2.182s. No full all-package candidate race rerun or
candidate CI pass is claimed; the focused race scope is listed above. No candidate
CI run, production deployment, merge or release is claimed by these local checks.

Actual official SDK boundary tests reach a503 HTTP observer once with packed
199/200/1000/1250 checks: serialized sizes77,641 /77,767 /328,039 /392,755 bytes
after V4 deadline SQL. They prove admission, not server execution. Aggregate999
args reaches it;1000 is rejected before send. Exact1MiB−1 /1MiB body sizes reach
it and1MiB+1 is rejected before send. No private SQL wire is copied for this test.
The separate local coherent backend tests are not official snapshot qualification.

An earlier instrumented1000-check callback test exceeded the fixed3s request
budget (`sqlite3: interrupted`), not a data race. The race callback fixture now
uses200 checks; no public limit or production time budget was relaxed. The
actual candidate service fixture still exercises199/200/1000 decisions through
the official SDK. Failed and passing logs are retained separately.

## Actual Kiri evidence ownership and outstanding gates

Euler owns cluster execution and cleanup; this worker starts no cluster
resources, containers, forwards or Chaos runtime. Reported actual candidate
3-reference-Pod gates include official S3-only ProbeCAS on an exclusive Floci
emulator, SQL-only query success and actual administrative route403, and the
opt-in service fixture (two concurrent full migration clients, bootstrap,
identity/PEP/catalog plus199/200/1000 coherent decisions and cross-client revoke).
The fixture was run against an owned fresh namespace, not production data.
Euler reports the V4 production manifest matches every source file and local
ARM64 Grant image config ID
`635955c437305b79f8e193901c8a41486c1ff067740404ef80c02970cd93b524`.
This is a local image config ID, not a registry manifest digest/release.
Two actual stateless Grant HTTP Pods became Ready, rejected unauthenticated
requests401, and passed allow/deny plus master-API provider-active PATCH200
ACK→both deny, then restore PATCH200 ACK→both allow. This uses Grant's own
test API credential, never Rhiza's runtime AdminToken. The earlier invalid
fixture UPDATE with require_one but no returned rows remains UNKNOWN and was
not replayed; an independent new fixture binding/resource was committed by a
normal official typed Execute with ExpectedRowsAffected1. Do not reclassify
that earlier unknown as non-applied from a later read or diagnostic log.

These gates do not yet establish guarded fault/DR qualification. Actual target
Pod-bound TokenRequest/SelfSubjectReview/SSAR, immutable SQL Secret source→target
binding, ACK retention, seal verification, live old strong/read-write rejection,
Service UID/selector switch, keepalive and in-flight concurrency need their own
execution evidence. A503 or `durability_unavailable` log alone is not a seal
proof; the official authoritative seal+operation-owner verification and identified
post-seal requests must be combined with credential/storage/peer controls.
Health/local reads can remain alive. Unknown writes are never inferred absent
from status or an empty later query and are never automatically resubmitted.

Euler additionally reports a30s UID-preserving minority peer partition PASS:
Chaos AllInjected while both Grant clients returned known allow200 and distinct
provider-creation201 ACKs; the isolated source network namespace retained S3/API
reachability while its peer transport failed. Timed AllRecovered restored peers,
all3 original Pod UIDs/restart counts/generation0 remained, no authority transition
occurred, and both ACK rows and decisions survived. This is not PodKill/replacement
or generation-switch evidence. The actual seal verification utility remains a
gate; no private HEAD decoder or inferred prefix/owner is substituted. The local
Floci accepts arbitrary synthetic credentials, so an actual read-only IAM-token
enforcement claim needs a separate denied-Put test or remains an explicit gap.

The [published .37 baseline](rhiza-v0.37.0-local-validation.md) remains historical
evidence; its full suite/CI does not qualify this candidate. Parent-owned baseline
CI49351579968 and contract49351580233 were green at5d03284, not this new feature.
S3 emulator success does not establish GCS/Azure or cloud parity. No compatibility
or schema migration for existing user data is introduced.

Nonsecret local evidence is retained outside Git in sibling
`evidence/reference-stage-a-3d9c1d20/` (module origin, validated archive inventory,
V1..V4 build/core manifests, normal/race/failure logs and validation results).
The owner export is copied only into this Grant-owned location. Temporary test
credentials/stores/peer processes are testing-owned and cleaned. Extracted source
and local build artifacts remain until Stage A consumers finish; later cleanup
must preserve retained logs and the original owner artifact.
