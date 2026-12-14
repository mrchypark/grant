# Reference-host candidate: local Kiri only

Explicit new main/test mode, not the default or a replacement for Data's local
learner + Exposure. Existing direct deployments remain supported separately;
permanent managed passive readers remain [Rhiza #454](https://github.com/mrchypark/rhiza/issues/454).

Candidate module `v0.37.1-0.20261214190634-3d9c1d205c12` resolves to
`3d9c1d205c126fc97ae61020a4a34172d32d752b`. It is a **candidate pseudoversion,
not stable v0.37.1**, and this overlay does not establish DR qualification.
Use the matching verified ARM64 image's actual repository-qualified manifest
digest for operator, InitImage, WriterImage and workload. Config IDs are not
manifest digests. No foreign checkout replacement is needed in either Go module.

Three official fixed reference-host voters own storage, membership, BeforeAck,
guarded generation admission, sealing/recovery and client Service switching.
Two stateless Grant Pods own domain authorization and use only the official
SQL SDK. Grant Pods are not voters. No PVC, embedded business sidecar,
custom host command/env, Async loss consent or Grant recovery controller exists.

## Installation contract

1. Use an owned dedicated local namespace. Verify the official `ProbeCAS` against
   its exclusive disposable emulator/bucket with a deadline before genesis.
   Timeout/unknown is not PASS; the diagnostic performs no remote deletion.
2. Adapt the matching candidate's normal operator/host RBAC and
   `deploy/operator/guard-only-rbac.yaml` from its exported artifact. Bind exact
   namespace/Service/SQL Secret names. The operator's target-SA TokenRequest
   privilege and target self-review RBAC are required and security-sensitive.
   Do not use a published .37 binary for this newer credential contract.
3. Privately create immutable single-key `grant-reference-sql` (`token`, random
   32..4096 printable bytes, no newline), then bind its actual UID and SHA256 in
   the [profile template](runtime-profile.example.json). Reuse that exact Secret
   through genesis/handoff. Identity/content replacement is unsupported and must
   fail closed. The separate immutable runtime-profile Secret contains admin and
   emulator credentials: **never mount or grant it to Grant clients**.
4. Fill exact image pins and private storage values; create the runtime Secret,
   then the [source CR](source.yaml). Its CRD container schema does not accept
   `imagePullPolicy`; verify official generated Pods use IfNotPresent. No custom
   container command/args/env are allowed in this fixed guard profile.
5. Once source UID is known, create the independent
   [SQL Service](sql-service.example.yaml) with exactly cluster-uid/generation
   selectors. Do not replace it or manually select mixed generations. Recovery
   selector switching belongs solely to Rhiza.
6. Privately create `grant-business` keys `master`, `app`, `gateway`, and
   `synthetic-goauthy-secret`; render this overlay for that namespace/image.
   The [Grant deployment](grant.yaml) mounts only the SQL token, no API token or
   runtime/profile/storage secret and has no Kubernetes RoleBinding. Its
   synthetic trusted-gateway configuration is not real Goauthy/Exposure E2E.
   The client NetworkPolicy allows only local SQL/DNS egress; real IdP egress
   needs a separately reviewed policy. Apply matching host/operator/emulator
   network isolation too; the client policy alone does not isolate the stack.

Use `kubectl --context=kiri` explicitly. Examples are templates, not authorized
production manifests. Never commit generated profiles, credentials or raw tokens.

## Adapter/read contract and executable fixture

`GRANT_RUNTIME_MODE=reference-sql` enables this explicit mode. It uses
`GRANT_REFERENCE_SQL_URL` and `GRANT_REFERENCE_SQL_CREDENTIAL_FILE` (optional
timeout, default 3s/max30s). Query always requests STRONG, never local fallback.
Full canonical migration is the first operation, then schema verification and
normal bootstrap. Execute/Migrate run once with their original SDK errors and
unknown/partial outcomes, without Grant outer retries. Closing Grant closes
only its SDK connection pool, never a remote host. Migration status is local
evidence, not durable absence; uncertain operations require official original-ID
reconciliation, never new-ID resubmission. Operational restart/reconciliation
policy must be reviewed separately; this adapter is not a migration coordinator.

Pure decision callbacks prepare immutable SQL observations and then recheck all
identity/PEP/catalog/candidate/action/decision reads in **one final official
QueryBatch**. Any changed result, read error, write attempt, expiry, timeout or
budget excess fails the complete decision. Slots do not prove generation or
coherence. Tuple JSON packing preserves predicates while fitting aggregate
999 arguments; it does not split snapshots or raise public recordScope's199 cap.
The official 64-query/256KiB SQL/1MiB body/2s limits still apply to the entire
operation. Arbitrarily large domain inputs/catalogs can fail closed; there is
no silent truncation, smaller public cap, partial success or multi-batch AND.

Fresh exclusive reference database only (synthetic data retained until the
execution owner destroys its namespace; no existing user data permitted):

```sh
GRANT_REFERENCE_INTEROP=1 \
GRANT_REFERENCE_TEST_SQL_URL=http://127.0.0.1:<owned-forward-port> \
GRANT_REFERENCE_TEST_SQL_CREDENTIAL_FILE=<private-token-file> \
go test -mod=readonly ./internal/grant -run '^TestReferenceServiceIntegration$' -count=1 -v
```

This exercises two concurrent full migration clients, canonical bootstrap,
identity/PEP/catalog and199/200/1000 coherent decisions plus cross-client revoke.
Default tests SKIP this actual-service fixture. Focused SDK-boundary tests use
a503 observer to prove request admission only, not server/snapshot execution.
Actual execution is recorded separately in the
[final Versity/Kiri report](../../../docs/verification/rhiza-reference-versity-kiri.md):
bounded local first-DR functional PASS, with authoritative seal, healed live old
Host rejection, Service/keepalive switch, recorded ACK/revoke retention and
verified cleanup. It does not qualify the templates generically or production.
Both Grant containers initially restarted after **MigrationOutcomeUnknown**;
subsequent readiness does not establish original-ID reconciliation or the safety
of restart-driven Migrate re-POST. No in-process outer retry is distinct from
process restart behavior. Direct/Data learner support and other report limitations
remain unchanged.
