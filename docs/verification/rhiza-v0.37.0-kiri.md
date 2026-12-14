# Grant-owned Kiri / Rhiza v0.37.0 qualification

This is Euler's sanitized execution report, integrated by the Grant implementation
worker. Independent code review is not execution proof. Nonsecret commands,
templates, helper sources and machine-readable receipts are retained outside Git
in `/Users/cypark/.codex/worktrees/rhiza-v0370-kiri/evidence/kiri`.
The finalized bundle includes `README.md`, `EXECUTED-COMMANDS.md` (actual command
audit) and `CLEANUP.md` (ownership and verified removal). These are distinct from
the reproduction recipe below. Euler's credential-byte scan of the retained
bundle passed; generated private credentials, databases and build artifacts were
removed rather than committed.
Commands below run from a **fresh copy of that reviewed artifact bundle**, not
from this Markdown directory or over retained results; private generated files
are not committed. The final implementation-worker default full suite and full
race suite both passed; see [local verification](../reviews/rhiza-v0.37.0-local-validation.md).

## Pins and scope

- Grant product commit `4bf91a44d4632987b3ef68d824c0bc66255483b1`; later `85dc5179a755253dd4fbcc1cf59f9226e4176071` is docs-only. Image production-file equality checked in `production-head-match.txt` against `production-source-sha256.txt` (test/docs changes excluded).
- Tested final Linux ARM64 image `sha256:e23e5277ee388d7a69dd91e68b2bcfdb91589223c67e0f3a437bf1c923926f77`, local tag `grant-rhiza-v037-kiri:candidate2`. Earlier candidate1 `sha256:bac80623d803e46798f00ff305d410ee1a1b3311b3fc57ac7da5fd01fb5d8ef7` precedes the explicit-direct private transport correction; all final checks used candidate2.
- Rhiza v0.37.0 `c03e553dedb6b6449f1383c91fa756ee9ba75a14`, Go 1.27.5, native pure-Go SDK. No Rust/FFI archive is consumed by Grant.
- Official Operator ARM64 manifest `sha256:a6d87c0124ff158701823fb2a8c16cea5c3ccba4b903f58d5910d99e8306547d`; official multiarch index `sha256:3f24f866052fb7301ac399cae826cc51d518a02bbdbc398a533c6814b5c1a5a6`.
- Floci S3 `docker.io/floci/floci@sha256:8e4febf54c41f18b68d7970e81143fea68ed5f50c54688fae0f23a122587a7b5` (2.6.0), isolated disposable bucket/prefixes, no live cloud.
- Local `--context=kiri` only, one physical ARM64 node (3 CPU / ~5.86 GiB allocatable). Replica HA/QUIC evidence, NOT multi-physical-node HA or production qualification. No remote push/merge/release.

## Verified

1. Fresh managed embedded BeforeAck genesis, three Grant Pods Ready, generation 0, no PVCs.
2. Synthetic trusted-gateway owner/viewer materialization; organization and membership; provider/action/role/binding creation; unauthenticated master route 401; unprivileged viewer role management 403; role-bound allow and out-of-scope deny on all three voters.
3. Normal Operator-driven candidate1→candidate2 image replacement preserved rows and allow/deny. Healthy-quorum ADD-first replacement completed.
4. Voluntary PDB-respecting Eviction of one exact owned Pod UID; replacement `addThenRemove`, `Completed`, certified final three voter IDs. Repeated under source NetworkPolicy adapted ONLY for namespace/app selector: final configID 11, generation remains 0, all three Ready, and revoked access denied on every final voter. This is normal lifecycle, not Chaos Mesh fault injection or generation-switch DR.
5. Source Service adapted only app selector/namespace successfully returned readiness from another in-cluster Pod after EndpointSlice settled; not merely a port-forward check.
6. Separate existing GRANT-native/direct configuration path: three actual K8s voter Pods + one actual passive learner Pod, all candidate2, Ready with zero restarts after corrected fixture. All voter/learner allow/deny, immediate revoke propagation, and learner administrative mutation 503 verified. It is NOT the managed append-only profile and does not qualify explicit `RHIZA_APP_MODE=direct` separately.
7. Small direct learner observations, three grant/revoke cycles, all first attempt: grant ACK→first correct learner response **6.023917 / 3.955417 / 20.024291 ms**; revoke **22.721583 / 26.018792 / 19.773417 ms**. Includes HTTP/port-forward, fence acquisition and on-demand catch-up; not autonomous background replication latency, a benchmark, or an SLO. See `direct-fixture/propagation.json` and source helper.

## Not qualified / unsupported

- Managed append-only→permanent passive `OpenLearner`: profile/ALPN/materializer API missing in v0.37.0; no valid supported public configuration to test, no fabricated latency. Upstream owner follow-up [Rhiza #454](https://github.com/mrchypark/rhiza/issues/454); no workaround/upstream source edits made.
- Embedded GuardOnly BeforeAck generation-switch DR: upstream rejects EmbeddedRuntime and custom environment; follow-up [Rhiza #453](https://github.com/mrchypark/rhiza/issues/453). `automaticRecovery=OFF`, no GuardOnly, no recovery request/annotation bypass. RhizaRecovery admission is not DR execution. See the [pinned startup and recovery contract](../rhiza-operator.md) for source references and the exact support boundary.
- Chaos Mesh: CRDs present but no running controller or daemon. No Chaos Mesh experiment, no Kiri quorum-loss fault injection/recovery PASS; no manual kill/deletion substituted. Normal voluntary eviction is explicitly separate.
- No real Goauthy/PocketBase/Exposure/KrakenD E2E, real credentials, migration, live cloud/provider parity, or multi-node physical failover.

## Exact source-overlay versus owned-fixture differences

| Aspect | Source managed overlay | Executed owned fixture |
|---|---|---|
| Namespace / CR | `grant` / `grant` | `grant-rhiza-v037-kiri-20261215` / `grant-managed` with fresh logicalID, owner labels/UID |
| App selector | `app=grant,role=voter` | `app=grant-kiri-smoke,role=voter` consistently on CR, Service and NetworkPolicy |
| Image | placeholder `grant:local` | local candidate1, then candidate2; pinned image IDs and import logs preserved |
| Operator | official multiarch index, pod-name identity flag | same official ARM64 manifest; equivalent namespace watch, upstream default election identity, upstream Helm resource/probe defaults; narrower CR-specific host RBAC and node `get` limited to `kiri` in uniquely owned ClusterRole/Binding |
| CRDs | vendored platform prerequisites | preexisting identical schemas REUSED, never applied/replaced/deleted/status-mutated |
| Storage | user-supplied private profile | isolated HTTP `grant-test-s3:4566`, S3 only, fresh BeforeAck prefixes and synthetic keys, Floci ingress namespace-only policy |
| Identity | configured OIDC secrets / provider supplied privately | synthetic OIDC configuration with unreachable `.invalid` origin; synthetic trusted-gateway identity and master coarse authz checks. Not real IdP validation |
| Private runtime | source managed CR does not enable SQL/read-fence listener | managed CR also does NOT enable it; no managed private TCP port opened. Direct baseline ONLY uses separate port 8200 and read-fence key |
| NetworkPolicy | ingress 8080/TCP; same-app voters 8100/UDP; egress unrestricted | final smoke + voluntary replacement tested with exactly those rules after only namespace/selector adaptation. Earlier genesis/image upgrade were before this policy. Direct baseline has separate labels and does not claim this managed policy coverage |
| Other components | only managed Grant composition | isolated Floci plus separate direct topology also present for baseline; no unrelated project resources modified |

Do not generalize these tests to the unmodified whole overlay, real IdP, all storage providers, private runtime policy, or generation-switch recovery.

## Reproduce (fresh owned namespace only)

Tools: POSIX sh, Go 1.27.5, openssl, jq, rg, kubectl, Kiri. Every Kubernetes command must specify `--context=kiri`. Source is the Grant-owned checkout, not another project's source.

```sh
SOURCE=/Users/cypark/.codex/worktrees/rhiza-v0370-kiri/grant
mkdir build-context
git -C "$SOURCE" archive 4bf91a44d4632987b3ef68d824c0bc66255483b1 Dockerfile go.mod go.sum api internal cmd | tar -C build-context -xf -
kiri build --platform linux/arm64 -t grant-rhiza-v037-kiri:candidate2 --iidfile rebuilt-image.id build-context
kiri image save -o image.tar grant-rhiza-v037-kiri:candidate2
kiri exec -i kiri-k8s ctr -n k8s.io images import - < image.tar
kubectl --context=kiri apply -f namespace.yaml
kubectl --context=kiri -n grant-rhiza-v037-kiri-20261215 apply -f floci.yaml -f operator-rbac.yaml -f operator-deployment.yaml
kubectl --context=kiri -n grant-rhiza-v037-kiri-20261215 rollout status deployment/grant-test-s3 --timeout=50s
./setup-private.sh
./create-bucket.sh
sed 's/candidate1/candidate2/' grant-cluster.yaml > fresh-managed.yaml
kubectl --context=kiri create -f fresh-managed.yaml
```

Wait for all three managed Pods Ready AND genesis/authority/roster evidence, not just Operator readiness. Use actual Pod names for commands below. `setup-private.sh` refuses existing credentials; it is syntax-checked as the consolidated reproduction script, not re-executed over populated test state. Builds can resolve different mutable base/apk dependencies later: record and qualify the new source/image hashes; bit-for-bit rebuild equivalence is not promised.

```sh
./smoke.sh seed MANAGED_POD
./smoke.sh voter1 MANAGED_POD
kubectl --context=kiri -n grant-rhiza-v037-kiri-20261215 apply -f tested-service.yaml -f tested-network-policy.yaml
./lifecycle-replace.sh MANAGED_POD
# Wait for addThenRemove Completed, final voter roster and all Pods Ready.
./smoke.sh revoke REPLACEMENT_POD
./smoke.sh revoked EACH_FINAL_MANAGED_POD
kubectl --context=kiri apply -f direct-k8s-v2.json
# Wait for direct three voters + learner Ready.
mkdir direct-fixture
cp smoke.sh direct-fixture/smoke.sh
ln -s ../private direct-fixture/private
./direct-fixture/smoke.sh seed grant-direct-0
./direct-fixture/smoke.sh direct-learner DIRECT_LEARNER_POD
./direct-fixture/smoke.sh revoke grant-direct-1
./direct-fixture/smoke.sh revoked DIRECT_LEARNER_POD
./run-propagation.sh
./smoke.sh learner-readonly DIRECT_LEARNER_POD
```

The existing `direct-fixture/` in this evidence directory is results only. Reproduction should copy manifests/scripts into a fresh work directory rather than overwrite archived evidence. `run-propagation.sh` dynamically selects the learner Deployment; its helper uses a shell launcher and cached `scripts/propagation-src` Go module.

## Initial fixture corrections (not hidden product regressions)

- `/tmp` user mount rejected by upstream reserved-path admission; removed, using Operator-provided tmp volume (also corrected by source worker).
- First synthetic action request omitted required `visibilityGranting`; 422 preserved in seed assertions, corrected to false and resumed without recreating objects.
- First direct fixture used snake_case for root Go Config JSON; preflight rejected missing shared store/S3 bucket. Corrected to exported Go field names, supplied storage to learner too, and recreated only never-ready direct test workloads. These were setup corrections, not chaos.
- First in-cluster Service curl immediately after creation got connection refused before endpoints settled. Correct selectors/three Ready EndpointSlice targets confirmed; same Service subsequently passed. No source Service/NetworkPolicy loosening.

## Cleanup and shared CRDs

`cluster-cleanup-verified.txt`, `process-cleanup.txt`,
`borrowed-s3-forward-cleanup.txt`, `image-cleanup.log`,
`crd-final-unchanged.diff` and machine-readable baseline/final comparisons record
the cleanup. Shared CRDs were never changed: Cluster/Recovery already
stored/served v1alpha2; Fence v1alpha1. Final checks compare
UID/resourceVersion/spec/storedVersions. Do not restore/delete them. Dedicated
namespaced workloads, RBAC, temporary credentials/DBs, own image tags/import
refs, port-forward PIDs and local build artifacts are cleaned; only nonsecret
evidence/helper source remains. Shared framework caches are intentionally not
pruned. The implementation worker's separate host-QUIC direct test also closed
its nodes/listener and verified its own disposable bucket absence; it did not
stop Euler's borrowed S3 forward.
