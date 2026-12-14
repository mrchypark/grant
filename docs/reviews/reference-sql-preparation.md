# Reference SQL preparation — disabled, not runtime-qualified

Historical preparation at `c45164e`. The subsequent explicit local Stage A
candidate is described in the
[reference-service overlay](../../deploy/overlays/rhiza-reference-candidate/README.md).
That work does not retroactively qualify this preparation commit or stable .37.

## Status

This preparation is **not a supported or enabled runtime mode**. Neither
`ConfigFromEnv` nor `OpenStore` selects it. No SDK factory, HTTP protocol,
Operator profile, deployment, recovery controller or fencing implementation is
introduced here. Existing direct configuration/API behavior is preserved; only
its authorization SQL construction is extracted into a shared domain helper.

The approved future topology is three official Rhiza reference-host voters and
a separate stateless Grant HTTP deployment using the official typed SDK and
Rhiza-owned private client Service, for this **explicit main Operator overlay /
test mode only**, not a global default or replacement for data-side learners.
The existing direct main/passive-learner topology remains unchanged. Data
provider learner + Exposure must remain local; permanent managed passive
replication ([Rhiza #454](https://github.com/mrchypark/rhiza/issues/454)) is an
independent unresolved full-topology gate, not silently replaced with central
SQL clients. Stateless Grant Pods must not count as native voters in health.
The main SQL client must not receive runtime administrator,
guard/profile, peer or object-storage credentials. Source/target generation
admission, durability, membership, Service handoff and recovery belong to Rhiza.

## Domain read plan

[The internal plan](../../internal/grant/reference_read_plan.go) requires a
consumer-defined `QueryBatch(context.Context, []rhiza.QueryRequest)` interface.
The **official implementation must guarantee one guarded generation-bound
SQLite snapshot for every ordered result, or an error for the whole operation**.
A loop of queries, equal AppliedSlots, strong SELECT 1 followed by local reads,
or independent linearizable chunks does not satisfy that interface contract.

Prepared values are hints. One final batch includes the exact qualified identity
binding and active user/org/membership, active provider/PEP mode/revision/app ID
and expiry, application readiness and optional verified token-client binding,
active HTTP/gRPC catalog and capability contract/action, and optional exact
record-candidate set. Catalog canonical content is fingerprinted as well as its
declared digest/generation and capability fields. Large UTF-8 content is read in
bounded cells and reconstructed only for this domain comparison, not as a new
snapshot/fencing proof. Every RBAC chunk (up to 90 tuples) is in the same batch.
Trusted internal tuple-only plans may omit PEP hints; a public PEP integration
must supply all security-relevant hints and cannot use that omission as a bypass.

The plan is bounded to 32 queries, 1,250 internally derived checks and 2 MiB of
SQL/argument domain content; canonical catalog content is separately capped at
2 MiB. These are preparation bounds, **not public API limit increases** or SDK
wire-size guarantees. The released SDK's aggregate argument/result/request
bounds must be reconciled before enabling it. All final requests are linearizable,
use one fresh agreement timestamp per execution, and check context and PEP expiry
before/after. Any changed hint, malformed/incomplete result or official error
returns no decisions. There is no retry, local fallback or slot-equality proof.

Mutation authorization CHECK assertions and DML remain inside the existing
single atomic Execute. There is no ad hoc remote migration SQL loop or automatic
retry after uncertain writes/migrations.

## SQL-only credential preparation

[The standalone config parser](../../internal/grant/reference_sql_config.go)
uses `GRANT_REFERENCE_SQL_URL`, `GRANT_REFERENCE_SQL_CREDENTIAL_FILE`, and
optional `GRANT_REFERENCE_SQL_TIMEOUT` (default 3s, maximum 30s). The credential
file is bounded, printable, at least 32 bytes, and distinct from Grant API keys.
There is no administrator token field, fallback, discovery or copying of the
runtime profile. Recognized engine-admin/peer/storage settings are rejected.
HTTP is acceptable only within the authorized private local test topology;
this preparation neither implements nor claims encrypted transport.

This parser **cannot prove server-side credential isolation or revocation**.
The official Operator/host must provision a distinct SQL-only Secret reference,
bind its immutable identity/content to source/target attestation and handoff,
enforce the SQL route allowlist, and fail closed on unsupported Secret identity
replacement or API uncertainty. Reuse of the same immutable SQL Secret through
fresh genesis and handoff is intended; transparent rotation is not required.
Giving Grant the current reference-host runtime AdminToken is forbidden.

## Verification and remaining integration gates

Focused commands (run from the Grant checkout):

```sh
go test -mod=readonly ./internal/grant -run '^TestReference' -count=1 -v
go test -mod=readonly -race ./internal/grant \
  -run '^TestReference|^TestUserAuthorizationScopeAndPolicy$|^TestLookupResourcesAndLearnerAuthz$' \
  -count=1 -v
go vet -mod=readonly ./internal/grant
sh scripts/verify-docs.sh
```

The tests use real native Local SQL plus a **test-only** coherent batch backend
that holds a shared mutex across fixture writes and the full query list. This
is not a Rhiza implementation, admission proof, official SDK wire test or
Kubernetes recovery result. They establish domain predicates, stale hint
rejection, application/client and large UTF-8 catalog handling, bounds,
error/partial/cancellation handling, and the independent-chunk counterexample:
an atomic A-to-B permission swap must never produce an impossible all-allow
conjunction from the final coherent batch. The concurrent fixture writer is
joined before stores/directories are cleaned up.

Final preparation results: focused normal PASS (`internal/grant` 7.941s),
focused race plus existing direct/learner authz and lookup regression PASS
(33.433s), package vet PASS, documentation/schema inventory PASS, and
`git diff --check` PASS. No full-suite or CI rerun is claimed for this slice.
The initial large-catalog fixture failed native request bounds; it was fixed
to use individual bounded staging requests and small preparation cells, not
relaxed limits. The final >140KB UTF-8 catalog test passed both normal and race.
Failed-fixture and final passing logs are retained separately outside Git in
the worktree sibling `evidence/` directory (`reference-domain-fixture-failed.log`,
`reference-domain-test-final.log`, `reference-domain-race.log`,
`reference-catalog-fixture.log`, `reference-vet.log`). All test stores/peer
servers closed; temporary credential files/directories were testing-owned and
removed. This worker started no container, Kubernetes resource or port-forward.

Before activation, still required: verified official SDK/server/operator pin;
tagged SQL codec and signed-integer bounds; guarded bounded QueryBatch admission;
official migration uncertainty reconciliation; live SQL credential isolation
through genesis/handoff; actual Grant call-site hint construction and routing
without the existing local-read optimization; concurrent Grant migration;
and fresh Kiri fault/recovery qualification including old-writer rejection and
Service/keepalive handoff. No such qualification follows from these unit tests.

The earlier [v0.37 baseline](rhiza-v0.37.0-local-validation.md) and
[Kiri baseline](../verification/rhiza-v0.37.0-kiri.md) remain separate evidence.
Draft PR43 baseline head `5d03284` CI run `49351579968` and contract run
`49351580233` passed; those runs do not cover this preparation or future
reference-service integration. No production, push, merge or release occurs
in this preparation slice.
