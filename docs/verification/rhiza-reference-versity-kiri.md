# Reference SQL / Versity: local first-DR functional qualification

**Result: local first-generation DR functional PASS, after a healthy baseline.**
This is the bounded result of Euler's isolated Kiri execution, independently
reviewed by Ampere and integrated here without product changes. It is not a
stable release, production approval, first-startup/restart reconciliation
qualification, or whole Data learner/Exposure topology qualification.

The sanitized execution bundle is retained outside Git at
`/Users/cypark/.codex/worktrees/rhiza-v0370-kiri/evidence/versity-stage-a23fccbb/`.
Its final `README.md` links individual payloads, commands, helpers and cleanup
receipts. Generated credentials, private profiles and raw private history are
not committed. The [implementation review](../reviews/rhiza-reference-stage-a.md)
and [source overlay](../../deploy/overlays/rhiza-reference-candidate/README.md)
describe the separate Grant-domain/official-Rhiza responsibilities.

## Exact inputs and topology

| Input | Tested pin / meaning |
| --- | --- |
| Grant product freeze | `3f18293414dcebe1f955227e21b678476fe10ff6` (V6); later documentation commits do not change it |
| Grant Linux ARM64 image | Config ID `a29df9e9dc9d2d1dc42b9d09fb2a5e95b9aa3888d4f0fe760a619edb256d8921`, **not** a registry manifest digest |
| Root and helper SDK | Candidate `v0.37.1-0.20261214190634-3d9c1d205c12`, origin `3d9c1d205c126fc97ae61020a4a34172d32d752b`, Go 1.27.5; no filesystem replacement |
| Official candidate Operator/reference host | Actual imported manifest `sha256:ef56807e78947d40de949a684b80687e497854130c431c00f7ba210df5ee55d6`; config `sha256:6f3da75e9d767b6edb16a043d43ee7038c336630054573556576e422db40555c` |
| VersityGW | Official v1.12.0 ARM64 manifest `sha256:64d410b6b0926a2ed38d4a8ab370ef2b66fb0563f9fa6ef06402b8708a302f49` |
| Separate read-only seal utility | `v0.37.1-0.20261214194622-8ab4d26ea885`; root/helper SDK and running images remain on 3d9 |
| Owned namespace | `grant-ref-versity-a23fccbb`, one physical ARM64 Kiri node |

Three fixed official reference-host voter Pods own startup, BeforeAck durability,
membership, recovery, generation sealing/fencing and the stable SQL Service.
Two stateless Grant HTTP Pods use the official typed SDK and **only the separate
SQL credential** for runtime access. Grant Pods are not voters, have no mounted
Kubernetes API token, and receive no runtime-admin/profile/object-store secret.
Actual authorization checks denied their Secret API access, exec, TokenRequest
and RBAC creation (`grant-SA-no-secret-control.tsv`). Grant implements domain
authorization, not a second recovery/fencing engine.

This is an explicit main/test mode, not the default. Direct/passive learner
deployments remain separate; Data's local learner + Exposure is not replaced
by centralized SQL. Permanent managed passive readers remain
[Rhiza #454](https://github.com/mrchypark/rhiza/issues/454).

The fresh exclusive Versity POSIX backend used emptyDir/internal IAM, with no
HEAD copy, old-data migration, proxy or verifier-contract exception. The retained
125-file production manifest matches V6; it covers production source/module/
Dockerfile inputs, not every file copied into the Docker build context. No
bit-for-bit future rebuild equivalence is promised for mutable build dependencies.

## Observed acceptance chain

1. **Storage gates before recovery.** Official 3d9 `ProbeCAS` passed conditional
   create, current/stale IfMatch, concurrent single winner and readback. A
   distinct actual USER reader, through Minio SDK 7.0.95, passed HEAD/GET/LIST
   against the actual source prefix (164-byte object, 32 listed objects), while
   PUT and DELETE returned 403 AccessDenied. Outside-prefix HEAD/LIST also
   returned 403. The diagnostic did not delete remote objects. See
   `cas-result.json`, `actual-source-reader-sdk-contract.json` and
   `reader-outside-prefix-result.txt`.
2. **Healthy baseline.** Two clients completed canonical Migrate/bootstrap,
   identity/PEP/catalog and 199/200/1000 coherent decisions with cross-client
   revoke. Both HTTP clients passed allow/deny, policy revoke/restore and
   empty raw batch 200. This does not qualify the initial startup failures
   described below (`sdk-service-interop.log`, `http-v6-smoke/result.txt`).
3. **Real bounded fault.** Chaos Mesh 2.8.9 partitioned the fixed original three
   voter Pod peer-IP pairs for 180 seconds. It blocked **all protocols between
   those pairs**, not just UDP 8100. Newly created target peers were not fault
   targets. Non-peer HTTP and storage/Kubernetes API controls stayed reachable.
   Both Grant clients returned 503 for a known allow, empty raw batch and new
   writes; failed writes remained UNKNOWN and were not replayed by the harness.
   `dr-fault/networkchaos.json`, `http-ledger.tsv` and `recovered.json` retain
   injection, response and timed-recovery evidence.
4. **Official automatic handoff.** Rhiza created the target's three Ready voters,
   with a new cluster UID at generation 0. Stable Service UID
   `141b0629-d679-41ab-8e57-27955e74d6c8` stayed unchanged while its selector moved
   from source `ce24f95b-eebe-4f65-9fe4-b47a560c0630` to target
   `ec8fe64e-e794-46c6-9d67-9278852aaa9a`. There was no manual seal/Service edit
   or Grant recovery controller (`after-handoff/service.json`, `target-pods.json`).
5. **Authoritative seal, not an inferred 503.** Before transition, the helper
   retained actual `LoadV1Alpha2Admission` in memory, independently observed
   source authority/RV 909241 and original Service UID. Actual persisted target
   assignment/bootstrap/root were joined to that same transition's target UID,
   operation and immutable profile. Official 8ab **Verify**, not merely Resolve,
   read authoritative HEAD/extent and verified the exact seal owner at
   `2026-12-14T20:29:02.879499Z`. Operation:
   `managed-before-ack/v1/2d5dfb0808262ba638d59bdb66dd0c4c815c92043a8d727c93699c742d0f9452`.
   See `prechange-admission-capture.json`, `actual-transition-target-join.json`
   and `seal-witness.log`.
6. **Old writers after heal.** After timed recovery and actual peer restoration,
   all three identified original live Pods (unchanged UIDs, zero restarts)
   rejected newly started STRONG queries and writes. A separately approved
   private admin harness called the official versioned SDK and the **same
   guarded Host**, bypassing only the SQL-token live check, not the generation
   guard. Valid pre-seal controls, post-Host `durability_unavailable` logs and
   additional actual versioned HTTP 503 payloads on old Pod 0 were retained.
   Grant never received that admin credential. A generic 503/error code alone
   would not prove seal causality; this conclusion combines the authoritative
   owner, exact live Pod/time, healed peers and credential/storage controls.
   UNKNOWN is not proof of non-application (`old-admin-postseal/`,
   `old-wire-status/http-ledger.tsv`).
7. **Existing connection and new request.** An old TCP connection was kept alive
   using LOCAL diagnostic queries only, never as authorization evidence.
   A new post-seal write failed UNKNOWN at dial count 1, without replay. The
   next **independent** STRONG request redialed (count 2) and succeeded through
   the switched Service. Conntrack identified the old backend
   (`keepalive-sdk.log`, `keepalive-original-conntrack.txt`). This is not a
   blanket guarantee about every in-flight request or connection drain.
8. **Recorded policy retention and new work.** Both Grant clients and all three
   target hosts read back the same two pre-DR HTTP-201 ACKed provider rows and
   the acknowledged SDK `binding-a` revoke. New-target creation returned 201,
   policy revoke returned 200, then both clients denied access; all three target
   direct STRONG readbacks passed. The claim covers those recorded synthetic
   policy ACKs/revoke, not bytewise equality of every unqueried row or arbitrary
   production data (`after-handoff/` payloads and ledgers).

### Observation times

The run occurred on **2026-12-15 KST**. Artifact timestamps below are the original
**2026-12-14 UTC** values; observation time is not exact seal-creation time.

| UTC | Observation |
| --- | --- |
| 20:23:05 | Source admission retained before changes |
| 20:25:04–07 | Pre-fault ACKs, fault request, AllInjected and first 503; one authz response about 22 ms, not an instantaneous-denial/SLO claim |
| 20:26:41 | New Service selector first observed |
| 20:28:04 | AllRecovered and actual old-peer restoration |
| 20:29:02.879499 | Authoritative exact seal owner verified |
| 20:29:50 | Old-socket write failed; next independent STRONG redial succeeded |
| 20:29:51–53 | All three old Host new STRONG/write probes failed |
| 20:31:53–57 | Restored HTTP ACK/revoke checks, new work and all three target STRONG readbacks |
| 20:33:56 | Additional identified old-Pod versioned wire query/write 503 |

The [corrected verifier timing contract](https://github.com/mrchypark/rhiza/blob/cb6af1f5/pkg/operator/managed_seal_verification.md)
requires source snapshot, independent authority and original Service UID before
transition. Actual target fields may be observed after status persists if their
same-attempt UID/storage/profile linkage is independently established. The helper
does not authenticate evidence history or collection times; owner mismatch is
failure, never an invitation to guess replacement parameters. This documentation
correction does not change 8ab code or require an image/SDK change.

## Startup and other limits

**Both Grant Pods initially logged at 20:21:12Z:**
`migrate Grant schema: migration outcome unknown: Post .../v1/sql/migrate: dial tcp ... connect: connection refused`.
Each container restarted once. This is typed **MigrationOutcomeUnknown**, not a
harmless refusal or proof the operation was never submitted. Subsequent Ready
and successful fixtures do **not** prove original-request-ID reconciliation or
the safety of restart-driven Migrate re-POST. Grant's Execute/Migrate call paths
have no in-process outer retry; Kubernetes process restart and subsequent startup
invocation are a separate lifecycle concern, still unqualified. Do not claim
“no automatic retransmission anywhere” across the entire lifecycle. There were
no additional Grant restarts during the healthy baseline/fault, and all six
source/target writer Pods had zero restarts. Both `.previous.log` files remain
in the evidence bundle.

Other explicit boundaries:

- One physical ARM64 node; no multi-machine/zone/disk-loss, chained second DR,
  production deployment or stable release qualification.
- GuardOnly fixes original bootstrap Pod UID/revision 1 and disables the normal
  replacement loop. This candidate did not pass PodKill/normal replacement;
  published .37 baseline replacement is separate evidence.
- Mandatory target-SA TokenRequest/self-review workflow completed through the
  reviewed implementation, but no standalone Kubernetes API audit receipt or
  permission-revocation race was injected. Pre/post SA/RoleBinding identities
  and no external permission changes are assumptions, not RBAC-check-to-seal
  atomicity or a lease.
- Actual Versity Pod/ReplicaSet identities, emptyDir and created manifest were
  retained; upper Deployment/Namespace UIDs were not separately preserved before
  deletion.
- No real Goauthy/PocketBase/Exposure/KrakenD/OBO E2E, managed permanent Data
  learner support, GCS/Azure/cloud parity or existing-user-data migration.
- Earlier Floci CAS/HTTP/quorum-heal PASS did **not** qualify IAM: separate
  reader credentials could PUT despite explicit deny. No Floci seal/DR PASS is
  claimed. V4's actual HTTP 500 failure and V5's corrected 503/heal evidence
  remain preserved. Fresh Versity PASS does not relabel either failed attempt.
- No blanket no-apply conclusion from 503, local status, missing readback or
  `durability_unavailable`; no harness replay of uncertain fault/probe writes.

## Local checks, review and CI separation

V6 full root normal tests PASS (`internal/grant` 137.052 s); full root race PASS
(`internal/grant` 336.062 s). Helper normal/race/vet, root vet, both module
verifications, documentation/schema/deployment/static checks passed once for
the stable source. Full timings and focused regression scopes are recorded in
the [implementation review](../reviews/rhiza-reference-stage-a.md). No Go suite
was rerun for this documentation-only integration. Ampere found no outstanding
P1/P2 in the final bounded source and independent payload/causality review;
that review is not a substitute for Euler's execution evidence.

Parent-reported CI on docs HEAD `4ac1c00c753e00d4c65f341697ee5d850408dfb0`:
go-verification in run 49384642457 succeeded (23m32s, including three provider
adapters, race, native quorum/restore and AMD64 container); contract run
49384641424 succeeded. Local-bootstrap had started at handoff; **no complete
workflow success or final-doc-commit CI result is inferred here**. Parent owns
push/CI follow-up; no merge, release or production action is authorized here.

## Cleanup and retained reproduction material

Euler verified the namespace absent, seven UID-checked owned cluster RBAC
objects removed, owned image aliases absent, all forwards/witness/watch and
node helpers stopped/removed. Shared 26 CRD UID/resourceVersion/spec/storedVersions
and webhooks were unchanged; baseline namespace UIDs were preserved. Known
credential values and encoded/decoded private TLS keys were absent from the
retained bundle. `/tmp/grant-rhiza-versity.Gl2ZyN` and the old Floci private root
were verified absent. No owned execution resource remains. Original producer
archives and shared Go/BuildKit/official dependency-image caches were preserved,
not pruned. Receipts: `cleanup-verified.txt`, `local-temp-cleanup.txt`,
`owned-cluster-rbac-identities.json`, `owned-image-aliases.txt`, `secret-scan.txt`.

The bundle retains performed shell scripts plus cached Go launcher/module
helpers for storage, SQL, witness and network diagnostics. Reproduction requires
a **fresh owned namespace, UIDs, bucket/prefix and credentials**, and new
pre-change admission capture. Do not rerun uncertain mutations from this run,
reuse its historical witness, reconstruct source state after the switch, or
execute retained scripts over the archived results. Adapt source templates only
as documented by the execution bundle; never commit generated private fixtures.

Selected final evidence SHA256 values (external bundle, not committed raw logs):

| File | SHA256 |
| --- | --- |
| README.md | `20d00bdfab6c38bbb19ff4956b3fb977b40789a8a18a09fd077ec72bfe974e01` |
| cas-result.json | `b64e4f4ae75d65d566448af6d611cb767f26b7eaf63f1b9908035eee5e12216c` |
| actual-source-reader-sdk-contract.json | `c27694a0190c569ece5d7b17ed9094e0470ce5b2ae0040e5bd00c814c1ce7858` |
| prechange-admission-capture.json | `2cef89c7b755f4b0dbf25afecad27bc469159bf8aa609f64dcc287af992b3f62` |
| actual-transition-target-join.json | `693f26ed2625b4d206fccfaff3340e214ce469f82a3679b8f865ecb96246cdc2` |
| seal-witness.log | `e8e2022dea7826a064375cca35c274aecd547efb4b23e6c7c9f359051cb78f67` |
| keepalive-sdk.log | `18db1c345edd269de798e3816697b4be59c4f0f551a6c3649f34a4b3b3e9e582` |
| after-handoff/result.txt | `d73b0fe6c9d61b90c050929f95435444dae181e4eb61fec9e8ec5a8b8f238ed9` |
| cleanup-verified.txt | `83ae95cb80b16ed8baaeff673e210bdbd5c6946531c4434d07e5b28b8957bdcd` |
| local-temp-cleanup.txt | `f044d97b01ec6efd48bc18bc49fca03d07ba6f06d60da8b1474f0cf6bddcf003` |
| secret-scan.txt | `f592f031972b9bbd1fe0ce7f388d2d148b72b92a6458b2db00ec6430c43d14bf` |
