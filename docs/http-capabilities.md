# Provider HTTP capabilities

Providers are authorization domains for service integrations using declared catalogs and authenticated PEPs. Kubernetes is one deployment option, not a prerequisite for this HTTP contract. External delegated-application onboarding is deferred to the [external application roadmap](external-application-roadmap.md). Principal authorization mode is released in [Grant v0.8.0](https://github.com/mrchypark/grant/releases/tag/v0.8.0); Exposure v0.3.0 is the phase 1 tested baseline, while the Goauthy two-audience opt-in requires Exposure v0.3.1. Phase 1 process fixtures and final CI passed. Supplier evidence does not establish deployment-specific IED, issuer or remote learner qualification. These APIs do not provide external onboarding or automatic provider renaming.

Grant stores authorization-significant HTTP contracts; it does not proxy provider traffic and never stores an upstream origin.

The Phase A API is inactive by default:

- `POST /api/v1/admin/providers/{providerId}/http-capability-generations` stages one immutable next generation.
- `GET /api/v1/admin/providers/{providerId}/http-capability-generations/{generation}` reads one stored generation, including staged or historical catalogs, without changing activation state.
- `GET /ops/providers/{providerId}/enforcers/{pepClientId}` is a private, master-only policy read. It returns the stored PEP and `ETag` even when inactive or expired or when no active catalog exists; a missing PEP returns 404.
- `PUT /ops/providers/{providerId}/enforcers/{pepClientId}` binds one globally unique PEP identity to one provider, independently of applications. Its body accepts `authorizationMode` as well as `lifecycle` and optional `validUntil`; legacy `applicationId` is rejected. Creation requires `If-None-Match: *`; updates require the GET's `ETag` in `If-Match`. Missing preconditions return 428 and stale preconditions 412.
- `POST /api/v1/admin/providers/{providerId}/http-capability-active` atomically activates or rolls back the provider pointer.
- `GET /api/v2/http-capabilities/catalog/{providerId}` returns only the active pointer generation to the configured service-authenticated PEP client.
- `POST /api/v2/http-capabilities/decide` re-resolves the active capability, verifies the exact method/path/query/resource/digest/credential evidence, evaluates the existing RBAC/application policy tuple and returns a short-lived receipt.

Admin catalog routes accept `X-Grant-Master-Key` or, when that header is absent, verified identity with `X-Organization-ID` matching the configured management organization and the corresponding exact platform RBAC authorization. Legacy application mode additionally requires application admission and trust/consent; the native user selector below omits only these application checks. The generation GET reuses `grant-management.admin.catalog.read`. Fetch and decision require `X-Grant-App-Auth-Key`; the server pins that service key to `GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID` and checks its active provider binding. The existing application-side management checks use `GRANT_MANAGEMENT_APPLICATION_ID`; `GRANT_HTTP_CAPABILITY_PEP_APPLICATION_ID` is a deprecated alias for that app ID, never a PEP identity. Authorized decisions require the same end-user identity used by the provider-forwarding request: the original Bearer credential or the private trusted-gateway assertion described below. Required organization context remains the default; only explicit catalog policies relax it.

<a id="candidate-principal-authorization-mode"></a>

## Released principal authorization mode

The server's PEP policy selects `application` (the default) or explicit `user`; requests cannot select or automatically switch modes. On creation, omitted mode defaults to `application`; on update, omission preserves the stored mode. Migration defaults legacy stored missing/null modes to `application`, but modern PUT rejects explicit null. User mode requires no Grant application record and skips application admission and consent while retaining verified Goauthy identity/client/audience, active local user, organization membership and RBAC checks. It does not provision OAuth clients, applications, bindings or trust.

User-mode catalog envelopes add `authorizationMode` and `pepPolicyRevision`; user decisions require `wireVersion: 2` and matching `pepPolicyRevision` in the request and response. Application catalogs containing the unreleased `resolved` context opt-in also publish this metadata and require versioned decisions for resolution. Ordinary application catalogs retain omitted metadata. Goauthy user audience evidence matches the resource audience verified by online introspection (exactly one), not necessarily the JWT's entire `aud` array; legacy application audience retains its app-ID meaning. The runtime key remains deployment-global `GRANT_APP_AUTH_KEY` with configured `GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID` and provider binding, not a newly issued per-PEP key.

The phase 1 tested baseline pair is Grant v0.8.0 and Exposure v0.3.0; Grant v0.7.0 does not implement this contract. [PR #14](https://github.com/mrchypark/grant/pull/14) merged as `1e0eea5eb435b0798441dce9a9b1b0a668f4ea3b`, with no file diff from tested `8b3cc0fc959f4d6ed6c4e6e2b396107218751c09`. Final [PR CI](https://github.com/mrchypark/grant/actions/runs/41950428624) and [manual full CI with Exposure process interop](https://github.com/mrchypark/grant/actions/runs/41950457179) passed; [image publication](https://github.com/mrchypark/grant/actions/runs/41958102856) also succeeded. These establish the phase 1 fixture/release results, not live IED or production issuer qualification. The two-audience profile below is supported by Exposure v0.3.1, not the v0.3.0 baseline. See the [principal specification](principal-user-authz-spec.md) for policy revisions, CAS, request/follow-up binding and issuer prerequisites. The remaining application-policy descriptions apply to application mode; user mode preserves record, batch and response RBAC while omitting only application admission/consent.

<a id="goauthy-jwt-profile-released-limit-and-unreleased-opt-in"></a>

### Goauthy JWT profile: Exposure v0.3.1 opt-in

Exposure v0.3.0's JWT path requires a single audience. The Goauthy owner reports that v0.3.8/v0.3.9 intentionally issue JWT `aud` as the deduplicated union of OAuth client ID and resource audiences, with `azp` equal to the client; introspection returns resource audiences only. Owner-provided [v0.3.8 references](https://github.com/mrchypark/goauthy/tree/v0.3.8) are `access_jwt.go:230–239`, `introspection.go:60–82` and `device_resource_test.go:148–152`. The reported actual token had two distinct JWT audiences: native Grant and UserInfo returned 200, while Exposure v0.3.0 correctly rejected it with 401 before contacting the PDP under its strict input contract. Published phase 1 fixture results do not establish support for that JWT profile.

The opt-in is supported in [Exposure v0.3.1](https://github.com/mrchypark/exposure/releases/tag/v0.3.1). The owner confirms [PR #4](https://github.com/mrchypark/exposure/pull/4) merged as `25b0a0eb3b610f21ca103a07e48d55e5069c43f8`, with the same tree as reviewed `61a62aa`; full [push CI](https://github.com/mrchypark/exposure/actions/runs/41967549454), [PR CI](https://github.com/mrchypark/exposure/actions/runs/41967555996) and [main CI](https://github.com/mrchypark/exposure/actions/runs/41967811570) passed. Its trusted opt-in settings are `EXPOSURE_GOAUTHY_USER_CLIENT_ID` and `EXPOSURE_GOAUTHY_USER_RESOURCE_AUDIENCE`. Both absent retains strict-single behavior; partial or invalid configuration, non-Goauthy use or equal client/resource values reject startup. Only user catalogs can use the profile: JWT `aud` must be exactly the unordered two-unique-element set `{configured client, configured resource}`, `azp` must match the configured client, and `iss` must match the configured issuer. No extra audiences, duplicates, first-audience selection or fallback are allowed. The audience hint is the configured resource.

The v0.3.1 profile preserves the original token/digest and Grant's authoritative online single-resource introspection, client/scope validation, UserInfo, fence and RBAC checks. Legacy application behavior stays unchanged; no Grant API, key, app or OAuth client is added. [Official image publication 41968036239](https://github.com/mrchypark/exposure/actions/runs/41968036239) succeeded. The owner independently verified the private linux/amd64 registry image and OCI revision `25b0a0eb3b610f21ca103a07e48d55e5069c43f8`, with immutable image reference `ghcr.io/mrchypark/exposure@sha256:342c611d1d75d23b1258bbfd09f09f0bec8cc8270662628b20b80f71ac903118`. **Operational acceptance is a separate check for each deployment and cannot be replaced by supplier CI or image proof.** Before rollout, verify a real-user positive and the negative cases against that deployment; hold rollout until its acceptance evidence is recorded. No live PASS follows from the supplier evidence recorded here. See the [principal specification](principal-user-authz-spec.md#goauthy-jwt-audience-프로파일과-exposure-v031-경계) for the trust boundary. Exposure v0.3.0 did not provide these settings and its two-audience rejection remains historical evidence of its strict input contract.

<a id="candidate-grant-native-upstream-verification"></a>

### Released Grant native upstream verification

The former `NativeAuthorizePlatformManagement` gap was an unconditional application check in Grant's own upstream handler; the separate generic real-PDP test with a business mock did not cover it. The released fix selects fenced Goauthy user/membership/exact platform RBAC authorization only for the active explicit-user canonical `grant-management` PEP matching the configured PEP ID. Both native handling and user PDP retain the configured ManagementOrg guard, preserving tenant-owner isolation even with a matching wrong-org binding. Missing PEP, noncanonical provider and explicit application mode keep legacy native application admission; a disabled canonical user PEP denies access. This is Grant's own control plane using the existing canonical provider constant, not hardcoded business application names or automatic provider renaming. No new headers, flags, approval or automatic app provisioning are required. Exposure forwards only the original Bearer/org authorization context to this upstream, with no master key or AppAuthKey; AppAuthKey remains private-PDP-only. See the [native selector contract](management-api.md#released-native-platform-user-authorization).

The phase 1 process interop fixture passed using the **same Grant server as upstream and PDP**, with zero application records, for native `GET /api/v1/admin/providers/grant-management/http-capability-active`: 200 and its body, wrong-org rejection with 403 despite a matching binding, and revoked-role rejection with 403, with no increase in upstream calls for either denied request. The business-mock generic test remains separate evidence. The successful final CI includes the native-selector and user-PDP ManagementOrg checks. This fixture uses controlled issuer responses; it does not establish live IED deployment, the real Goauthy deployment's version/behavior, or phase 2 remote learner verification.

## Existing capability semantics

The generation GET is voter-only and always uses a strong read, regardless of the database's default consistency. `generation` must contain decimal digits and be in `1..9223372036854775807`; invalid, zero, or overflowing values return 400. An absent provider/generation pair returns 404. A 200 response contains exactly `providerId`, `generation`, `catalogDigest`, `capabilityCount`, `responseResourceCount`, `capabilities`, and `responseResources`. Both arrays are always present, using `[]` when empty. The capabilities and response graph come from the stored immutable canonical JSON; `catalogDigest` is the stored digest, not a hash of this response envelope. There is no activation metadata or PEP lease, and no active PEP registration is required. The server assembles large canonical catalogs from ordered chunks within one strong query snapshot.

`public_authn` entries deliberately have no action/resource and never call the decision endpoint. They are still exact catalog entries; The provider PEP owns their limiter, secret redaction and fixed-origin forwarding. `authorized` entries must name an existing provider action and one closed resource extractor. Phase A accepts only `pathSegment`, `queryScalar`, `jsonPointer`, and `constant`; `stringTemplate` is not a stageable contract. A query scalar must be a required member of the exact query policy. A JSON pointer is the explicit body-extraction trust boundary: the authenticated provider PEP supplies the scalar, while Grant binds it to the exact forwarded JSON body digest and length, the opaque forwarded-header digest, principal, and request. Grant does not independently parse or verify the `Content-Type` header value. Phase B must prove that same-principal/request extraction before enabling such a capability. Unknown extractor kinds, methods, paths, query shapes, stale catalogs, disabled capabilities and cross-provider PEP identities fail closed.

The three Exposure-specific routes (`/api/v1/exposure-authz/read`, `/api/v1/exposure-authz/plant-read`, `/api/v2/exposure-authz/decide`) and their fixed `plant.get` contract are retired and return 404. Generic HTTP capability routes remain supported. Consumers must explicitly provision the provider/action, stage and activate a catalog, bind their PEP, and send the required request evidence. No automatic alias or migration is provided. There is no current authority-import REST route; use the membership, role and binding APIs with readback, or canonical native backup/restore as appropriate. The optional PocketBase application identity configuration remains supported.

PocketBase deployments use the configured canonical issuer and verified collection/record identity. Credential evidence subject is `pocketbase:<issuer>/<collectionId>/<recordId>`; audience is the server-configured PocketBase application ID. These values are verified against auth-refresh, not accepted from caller JWT claims.

`request.authorization` selects `forward-user` (also the default when omitted), `service-token`, or the unreleased `trusted-identity` transport described below. The latter two are allowed only for `authorized` capabilities and are covered by contract/catalog digests. Service-token transport requires the PEP to replace the caller credential with its configured server-owned upstream credential only after Grant allows the exact request. No service credential is stored in the catalog or returned by Grant. `public_authn` cannot select `service-token` or `trusted-identity`.

`response.errorStatuses` optionally lists sorted, unique HTTP statuses 304 or 400 through 599 that the proxy may preserve after enforcing the response body/header limits. Empty or absent retains the default upstream-error behavior. Redirect statuses are never admitted by this field. This list is part of the canonical capability digest.

A path template may contain multiple uniquely named variables. A `pathSegment` resource extractor selects exactly one existing variable; the other segments stay bound by the complete canonical request path. By default, every captured segment must contain 1–256 ASCII letters, digits, `.`, `-`, `_`, or `:`; empty segments, `.`/`..`, percent encoding and backslashes are rejected. The selected resource additionally satisfies its configured scalar format. This supports nested management routes without granting authority over arbitrary path patterns.

## Bounded request and file transport

`request.body` supports `none`, `json`, `opaque`, and `multipart`. Opaque and multipart bodies require a positive `maxBytes`, a sorted `contentTypes` list of canonical media types, and `content-type` in `forwardHeaders`. Exposure hashes and forwards the original bytes, including multipart boundaries; it does not rewrite JSON or multipart fields. Body resource extraction remains JSON-only. Constant, query, and JSON extractors may coexist with independently validated path variables.

Query parameters may use `format: text` with `maxBytes` from 1 to 4096 and explicit `repeated: true`. Canonical query pairs use strict RFC3986 escaping, sorted keys and preserved order within repeated values; the original upstream query remains unchanged except for the explicit record filter described below. A repeated parameter cannot identify a single resource. `pathParameters` can declare a variable as `utf8Segment` with a decoded-byte bound; encoded separators, percent signs after decoding, traversal, controls and invalid UTF-8 are rejected. Undeclared variables retain the existing ASCII-only behavior.

File and conditional request headers can be explicitly allowed, including Range and If-Range, and bounded responses can preserve Content-Range, Accept-Ranges, Content-Disposition and Content-Length. The existing `errorStatuses` list also accepts 304, alongside 400–599; it does not enable redirect following.

## Record-level list scope

An authorized GET catalog entry can declare `recordScope` with `filterParameter`, `rowKey`, `grammar: fexpr`, `maxIds`, `maxFilterBytes`, sorted explicit ordinary field-path `allowedFields`, and an optional `sortParameter`. Its existing action and resource type identify per-record authority. The constant resource ID identifies the list request only; it does not grant all records or require a fabricated collection permission.

Grant verifies principal and active organization membership, plus application action scope and consent in application mode, then evaluates exact candidate record IDs through its existing authorization engine in one fenced view. User mode omits only application admission/consent. The decision includes `recordScope.ids` as a sorted unique list. An empty array means a legitimately empty result scope; a missing scope is not equivalent. Literal `*` remains a literal resource ID, never a wildcard. Candidate enumeration is capped at 1000 and authorized output at the catalog's `maxIds` (at most 199); overflow fails closed rather than truncating.

Exposure independently parses the client filter, permits only catalog-declared scalar fields, and combines the ACL expression with the client expression using AND. It sends this filter to the existing upstream API so pagination and totals describe only authorized rows. Scope and client expressions must fit the upstream fexpr limit of 200 expressions and the catalog's byte bound. Related-record expansion, relation traversal and undeclared query parameters are rejected until an explicit authorization contract supports them. Catalog authors must supply field semantics; a field name alone does not establish that it is safe or non-relational.

A record-scope catalog permits no arbitrary query passthrough. Apart from its bound filter and sort parameters, it may declare `pagination.pageParameter`, `pagination.pageSizeParameter`, and `pagination.skipTotalParameter`. Page values use canonical unsigned 32-bit decimal (`format: uint`); the count flag uses exactly `true` or `false` (`format: bool`). Every remaining query parameter is rejected, even if its value would satisfy a scalar format. This blocks undeclared expansion, field projection and unbound sort options. The operator is trusted to map these roles to genuine upstream pagination/count controls; the proxy cannot discover semantics from an arbitrary parameter name. Root-field and resource mappings have the same explicit trust boundary.

## Atomic request-array batches

An authorized POST with a constant resource and no query can declare `batch`. The request uses bounded opaque JSON/multipart transport; the batch policy identifies the root request array, metadata fields, eligible child capability IDs and optional upsert/multipart encodings. This is generic catalog data, not a PocketBase route switch inside either runtime. Eligible children are enabled, non-batch POST/PATCH/DELETE capabilities with constant/path resource extraction, no query, and the same upstream authorization mode. Child metadata is closed; arbitrary record-body properties remain provider input.

```json
{"encoding":"request-array","requestsPointer":"/requests","methodField":"method","urlField":"url","bodyField":"body","headersField":"headers","maxOperations":20,"allowedCapabilityIds":["files.create.0","files.update.0"],"upserts":[{"method":"PUT","pathTemplate":"/api/collections/files/records","createCapabilityId":"files.create.0","updateCapabilityId":"files.update.0","idPointer":"/id"}],"multipart":{"payloadField":"@jsonPayload","fileFieldPatterns":["requests.{index}.{field}","requests[{index}].{field}"]}}
```

Exposure interprets the bounded original request before sending anything upstream. It rejects recursive batches, unknown child routes/metadata, origins, queries, supplied child headers, ambiguous multipart payloads and invalid attachment indices. It forwards the original outer bytes exactly once only after one Grant decision permits the root and every child. PocketBase retains responsibility for validating and atomically executing its native batch; Exposure does not fan children out into separate HTTP writes.

The decision input adds ordered `batchChildren` plus `batchDigest`. Each child carries its original array index/method/path, active capability ID/version/contract digest, derived method/path, canonical empty query and header digests, semantic JSON body digest/length, and existing resource evidence. The original outer `bodyDigest`/`bodyLength` bind all forwarded bytes, including multipart attachments. Child body digests describe the interpreted JSON body, not the multipart HTTP body synthesized internally by PocketBase. Exposure is the trusted extraction boundary, as with `jsonPointer`; Grant does not independently reconstruct the original body from these descriptors.

`batchDigest` uses the same canonical JSON SHA-256 algorithm as capability contracts, applied to the ordered child descriptor array. The decision echoes it together with the existing outer request binding, body digest and principal metadata; Exposure validates all of them before forwarding. Ordinary capabilities reject unexpected batch evidence. Grant rechecks the active catalog, PEP and principal and evaluates root plus all children within one fenced read snapshot. Any denied child denies the entire request; no partial authorization receipt or upstream write is produced.

A declared PUT upsert with an ID requires both create(collection) and update(record) authority. It emits create then update descriptors at the same index, sharing `originalMethod`, `originalPath`, `upsertId` and semantic body digest/length. Grant validates the exact pair against the catalog recipe. An upsert without an ID requires the create check only. This conservatively avoids an existence pre-read and its race; even when the eventual provider branch is create, an explicit ID still needs both permissions. The catalog currently bounds requests at 20 operations (at most 40 checks for upsert pairs).

## Buffered response expansion authorization

A catalog may include one `responseResources` graph after `capabilities`. The field is omitted when absent, preserving legacy catalog digest bytes. Each graph node declares `key`, `actionId`, `resourceType`, `idField`, `idFormat`, `identityField`, `identityValue`, and sorted `relations:[{field,targetKey}]`. Relation edges permit traversal to a separately authorized resource; they never inherit a parent's grant. Graph actions must be registered for the provider. Cycles are allowed in schema data, but each requested path and returned occurrence is bounded.

A GET record/list capability can reference that graph with:

```json
{"rootKey":"permissions","recordsPointer":"/items","expansionField":"expand","queryParameter":"expand","maxDepth":6,"maxRecords":200}
```

This object is stored as `responseAuthorization`. An empty `recordsPointer` means a detail object; a list selects a declared root array and retains its `recordScope`. The query parameter is optional bounded text. Both runtimes validate comma-separated relation paths against the graph before the upstream read; unknown edges, reverse/join forms and excessive depth are rejected. Ordinary reads without requested expansion retain their existing single decision path.

For requested expansion, Exposure buffers the native response before writing headers or body to the caller. It validates record identities, graph edges, requested paths and parent relation IDs, then describes every root and expanded occurrence as ordered `responseReferences:[{resourceKey,id,parentIndex?,relationField?}]`. Root references have no parent; child references point backward to a parent and name its declared relation edge. Maximum depth is six and maximum total occurrences is 200, including repeated records. Missing/null relations may yield no child; unknown/unrequested expanded fields do not become implicit grants. The native error/status and bounded-body behavior remains governed by the response contract.

One post-response decision reuses the original request/principal binding and adds `responseDigest`, `responseLength`, and `responseReferencesDigest`. The last digest is canonical JSON SHA-256 over the ordered references, with an empty list represented as `[]`. Grant verifies the graph-derived action/resource tuples and rechecks the active catalog, PEP, principal, root access and every related record within one fenced snapshot. Scoped lists recheck identity, active membership, RBAC and exact root IDs, plus application admission/trust/consent only in application mode, rather than requiring a fabricated collection-wide grant. An empty list still requires the mode-appropriate checks even with no references; user mode never requires application admission or consent. A missing related grant or a revoked root denies the whole buffered response.

The response echoes both digests and length, and Exposure verifies them before forwarding the original bytes unchanged. It does not trim expansion fields, prune records, or rewrite native counts. If post-response authorization is denied or unavailable, none of the upstream response bytes are released. The trusted Exposure parser is the response-extraction boundary; Grant verifies its digest-bound descriptors rather than independently receiving and reparsing the business response body.

HTTP decision issuance revalidates the active PEP lease and caps the receipt at
the earlier of its normal five-second lifetime and `validUntil`. Header-json scoped and
single-resource decisions also carry agreement expiry, for explicit as well as
resolved organization contexts. Evaluation and lease lookup share a validation
time and read fence; an agreement that expires before issuance cannot yield an
allow receipt. Agreement bounds conservatively include active same-action
bindings in the evaluated organization, so an unrelated short lease can shorten
the receipt. This does not add agreement-lease propagation for batch children or
response-reference graphs.

## Optional JSON scope transport

These additions are unreleased. They are generic catalog contracts, not a backend-specific adapter or deployment qualification.

`recordScope` may declare `transport: "header-json"`, `scopeHeader: "X-Authz-Scope"`, `grammar: "json"`. The header name is exact and server owned. Existing filterParameter/rowKey/allowedFields/sort/pagination constraints remain; maxFilterBytes bounds the client filter independently. Grant returns the same complete `recordScope.ids` receipt field, evaluated in one fenced view, with at most 5000 candidate IDs per organization, at most the catalog maxIds (up to 5000), and at most 48 KiB serialized scope. Larger results fail closed. Internal reverse lookup uses ordered pages of up to 1000 authorized IDs at one validation time; no cursor or partial scope escapes to the caller. There is no separate-view chunk union or OR expression in this transport. The PEP must verify the whole receipt before constructing the authorization context header and the backend must apply scope before querying, filtering, sorting, paging, counting or projecting. Scope IDs alone are not field authorization or a reusable permit. Keep the whole decision/context within the existing 64 KiB transport budget.

Omitting transport and scopeHeader preserves the existing fexpr serialization and digest and its candidate 1000/output 199 limits. Do not enable JSON transport on a backend that has not implemented the matching private context contract.

### Explicit mutation scope

`recordScope.mutation: true` opts one POST, PATCH or DELETE capability into
bounded header-json scope with a constant collection selector. POST/PATCH require
bounded JSON and DELETE an empty body. Query, filter, pagination, projection and
response-reference policies are excluded. The single allowed field is rowKey.
Each action evaluates its own parent-resource bindings. The backend must check
the create parent, or resolve the current row parent inside the mutation
transaction, before effects. The receipt remains bound to subject, action,
method, path, query, body, ordered IDs and expiry. No generated row binding is needed.

Read header-json scope may declare sorted unique `contextParameters`, each
matching an explicitly declared exact query parameter and its bounded format.
They cannot collide with filter/sort/projection/pagination roles; raw query bytes
remain receipt-bound. Native JSON leaf projections may narrow an allowed root;
the backend still enforces schema and field authorization.

### Trusted identity upstream

An authorized capability may opt into `request.authorization: "trusted-identity"`. This binds the trusted-PEP identity transport rather than forwarding the user's Authorization or a backend service token. After full receipt validation, the PEP supplies only the server-owned existing trusted-gateway key/subject/client-ID contract, plus explicitly allowed request context headers, to its fixed private upstream. It must strip caller identity claims and never emit a master key. This mode is not allowed on public capabilities. The native receiving service still evaluates local user authority; it is not an automatic administrator permit.

For Grant management, generate `grant-management-catalog -generation 1 -authorization trusted-identity`. The default remains forward-user, and the different identity transport produces different bound contract/catalog digests. Use the direct private Grant PDP address to avoid routing a management decision through its own enforcement proxy. Operational `/ops` and bootstrap are excluded from this catalog. The dedicated configured management organization and exact platform actions remain required; a business administrator does not automatically become a platform operator.

### Resolved organization context

`organizationContext: "resolved"` permits a truly absent organization header.
A supplied valid header retains its exact native context fence. Candidate
contexts are active memberships of the active user in active organizations,
capped at 1000 with a limit-plus-one overflow check. Hierarchy and agreements
extend resource rights inside a subject context; they do not add contexts.
Native single-resource evaluation permits if any eligible context permits.
Native header scopes are fully enumerated, unioned, sorted and deduplicated.
Read and mutation actions retain separate authority; membership alone grants none.

Resolution shares one outer fenced snapshot and one validation time. A retry
discards the whole union, allow flag and lease. The live clock checks expiry;
the shortest contributing agreement lease bounds the receipt, and Exposure also
clamps it to verified credential expiry. Any dependency, budget, ID, byte, page
or candidate overflow fails the whole request, with no remote fallback.
Application ownership, action admission and consent remain native per-context
checks. User mode does not fabricate an application.

Resolved capabilities use versioned PEP receipts. Application catalogs containing
resolved capabilities explicitly publish application mode and policy revision;
ordinary application catalogs retain omitted metadata. Default required and
explicit orgless modes retain their meanings. Resolved context excludes batch
and response-reference authorization. Its collection scopes use one of the
explicit bounded transports: header-json, native-query-membership or pep-mutation.
Exact-resource decisions can omit scope. Platform management still requires its
explicit configured organization. Native READ and PEP mutation transports do
not add backend context adapters.

## Configuration boundaries

| Category | Configuration and effect |
| --- | --- |
| Process startup | `GRANT_AUTH_PROVIDER=gateway` requires an independent `GRANT_TRUSTED_GATEWAY_KEY` of at least 32 bytes, distinct from required master/app keys. It needs no IdP URL/client/secret. The existing default remains `rauthy`, and optional adapters remain available. Changing environment requires a process restart. |
| Private caller binding at startup | `GRANT_APP_AUTH_KEY` authenticates PDP/catalog callers; `GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID` pins the expected PEP. Neither grants user authority nor selects user mode. The gateway key authenticates identity assertions; it is not a master key or backend administrator credential. |
| Runtime topology at startup | Voter/learner, Rhiza, remote-node and read-fence settings configure storage and transport. Versioned decisions and resolved scopes require local fenced authority; they do not fall back to a remote legacy decision. Learners need their own replica configuration and private fence access, not voter peer credentials. |
| Immutable catalog | `request.authorization`, `organizationContext`, `recordScope` (including mutation, query roles, pagination and projection) are per-capability data, not environment toggles. Recompute contract/catalog digests, stage a new generation and explicitly activate it. `grant-management-catalog -authorization trusted-identity` generates data only; it does not configure a running server or grant permissions. Its default stays `forward-user`. |
| Live policy | Private `/ops/providers/{providerId}/enforcers/{pepClientId}` selects `user` or default `application` mode, lifecycle and expiry, with policy revision/CAS. This is independent of the startup authentication provider. Memberships, roles, exact action/resource bindings and, in application mode, application admission/consent remain live authority checked inside the fence. No restart is needed for these policy writes. |
| Management startup boundary | `GRANT_MANAGEMENT_ORGANIZATION_ID` fixes the platform operator organization; application-mode management also uses `GRANT_MANAGEMENT_APPLICATION_ID`. Catalog or business-role edits cannot turn a tenant administrator into a platform operator. Bootstrap and `/ops` remain separate private operations. |

In gateway mode the authenticated PEP asserts `X-Grant-Subject` with the private
`X-Grant-Gateway-Key` and, when needed, `X-Grant-Client-ID`. It must online-verify
the original credential, use a stable issuer-scoped subject, strip caller identity
headers and clamp forwarded receipts to verified credential expiry. Grant maps
the subject through its existing gateway identity namespace; it does not validate
the original bearer or issuer in this mode. Provider-bound user checks and resource
lookup accept this identity without an application record, but still require the
explicit live `user` PEP policy, active local user/membership and exact authority.
This is a private trust contract, not permission to expose identity headers on a
public listener. Matching PEP/backend scope enforcement and deployment-specific
acceptance remain required; Grant unit/race tests alone do not establish them.

## PEP-only native query membership (unreleased)

`recordScope.transport: "native-query-membership"` is a separate opt-in READ
transport, not an alias for `header-json` or the existing expression mode. Grant
returns the same complete sorted `ids` and canonical ordered-ID `digest`, using
one fenced snapshot, one validation time and bounded internal pages. It retains
5000 candidate IDs per organization, up to the catalog's `maxIds` (at most 5000),
48 KiB serialized scope and the existing read budget and agreement/PEP leases.
There is no truncation, cursor permit, OR-199 fallback, or separate-view page union.
Resolved organization context explicitly supports this transport with the same
active-membership, native action/resource, application and lease checks.

The catalog selects a fixed-width lower-ASCII-alphanumeric domain with
`tokenLength` (1–256 bytes) and `tokenFormat: "lowerAsciiAlnum"`. Grant rejects an
authorized ID outside that domain rather than returning a partial scope.
`scopeParameter` names a server-only native query carrier; it cannot be declared
as a public query parameter or filter/sort/projection/pagination role, including
case aliases. `scopeReference` is one
bounded native identifier reference, optionally `@`-prefixed, with ordinary dotted
identifier segments. Its final segment must exactly equal `scopeParameter`;
the preceding namespace stays backend-owned catalog data, not a fixed request macro or
an expression template. Neither field is accepted on other scope transports.

The PEP encodes the complete IDs as `|id1|id2|...|idN|` and supplies the configured
carrier exactly once. Its native predicate combines the nonempty row-key guard
and reference membership with the fully parsed admitted client filter. An empty
scope uses an always-false predicate. `maxExpressions` must admit at least the two
reserved authorization leaves: a budget of 200 permits at most 198 client leaves,
not 199. `maxFilterBytes` bounds the final decoded filter, and
`maxEncodedURLBytes` bounds the entire emitted URL. The PEP, not Grant, parses and
emits that native filter and enforces these outgoing budgets. Grant stores and
binds the policy; it does not execute backend query syntax or fetch business rows.

The mode requires GET, no body, authorized access, `request.authorization:
"service-token"` and explicit `responseProjection`. It excludes mutations,
batches, expansion authorization and context query parameters. The backend stays
an ordinary native API: no authorization-context header or backend scope
interpreter is involved. The PEP must reject client carrier spoofing, check the
whole receipt, apply the native predicate before native sort/page/count, verify
response selectors, and project allowed fields before releasing success bytes.
No local row filtering, count repair or page fanout substitutes for native scope.

### Generic response projection metadata

`responseProjection` is an optional authorized/service-token output feature:
GET supports root/list responses with or without `recordScope`; separate
POST/PATCH JSON mutation policies may declare root-only success projection.
Its typed field order is `recordPointer`,
`listItemsPointer`, `fields`, `internalScopeField`, `envelopeFields`,
`queryParameter`. Exactly one pointer is present: `recordPointer: ""` selects a
root record, while `listItemsPointer: "/items"` selects one top-level array.
Explicit null, duplicate/aliased/unknown policy members, nested envelopes,
unsorted or duplicate fields, wildcards and modifiers are rejected.

`fields` is the nonempty exact output whitelist and default, with ordinary dotted
paths. A declared root grants its entire subtree; permission for a child does not
implicitly grant its parent. List policies enumerate sorted unique
`envelopeFields`, including the selected array member; root records have no
envelope. `internalScopeField` is required and equals `recordScope.rowKey` for
native membership. Without scope it is optional; if set it requires a pathSegment
resource, and the PEP verifies it against the checked receipt resource ID.
Constant-action lists/views omit it.

The optional `queryParameter` follows `envelopeFields` and falls back to
`recordScope.projectionParameter`. If both are set, they must match. An effective
parameter must be explicitly declared as optional, nonrepeated bounded text. If
neither is configured, the PEP enforces the default output policy without
inventing a backend query parameter. Grant treats field names, response shapes
and backend budgets as typed, digest-bound catalog metadata, not a separate
field-authorization decision API.

For READ, the PEP projects only bounded valid HTTP 200 JSON; POST/PATCH success
projection additionally supports 201 and must select a single root record.
Projection preserves native values and
envelope count/page semantics, rejecting selector mismatches and removing internal
fields before output. Existing `response.errorStatuses` admission still controls
error passthrough: declared native errors retain their status/body and no-store;
projection does not replace them with blanket dependency errors. File/range/HEAD,
304 success projection and expansion graphs remain excluded. Native READ transport
does not permit writes; scoped mutations are a separate feature below. DELETE
success projection is not supported. A post-dispatch mutation projection or
transport failure is an unknown outcome, not a rollback or retry guarantee.

Exact membership additionally requires application-owned proof that all stored
candidate selectors have the declared fixed-width lowercase scalar domain and
that the configured reference denotes the carrier. Scope-token checks alone do
not establish stored-row invariants. No new database constraint or schema rule is
created here; without that native-backend proof, deployment remains unqualified.
All new optional fields are omitted on older catalogs, preserving their typed
serialization and digests. Contract/catalog changes require new pins and explicit
activation; no new startup environment switch or decision wire is added.

## PEP-only catalog overview (unreleased)

| Feature | Catalog declaration | Enforcement boundary |
| --- | --- | --- |
| Native READ membership | `recordScope.transport: native-query-membership` | PEP adds one server carrier and bounded native predicate before backend sort/page/count. READ only; no backend Grant context. |
| Response privacy | `responseProjection` | GET root/list 200; POST/PATCH JSON root-only 200/201. Explicit whitelist/default, internal selectors removed, admitted native errors preserved. |
| Normal-writer mutations | `request.fieldConstraints`, `request.scopeBinding`, `recordScope.transport: pep-mutation` | PEP constrains original fields, checks action-specific parent scope and normal-writer invariants, performs fixed ordinary lookup for PATCH/DELETE, then checks leases before dispatch. |
| Scalar data criteria | `dataConditions` | PEP composes explicit scalar criteria with client/native scope once before page/count and checks original responses before projection. Not composed Grant permissions. |

All are opt-in digest-bound catalog metadata. They do not create new startup
registries, schema constraints, IdP adapters, permission inheritance or wildcard
bindings. Field names, token lengths, native paths/references and reviewed resource
domains belong to application profiles; no backend/product names are built into
common admission. Activation still requires reviewed cross-service catalog pins
and actual backend qualification.

### Parent-scoped mutation metadata

Request serialization appends `fieldConstraints` then `scopeBinding` after
`contentTypes`, omitting absent policies. `fieldConstraints` serializes
`allowedFields`, optional `requiredFields`, then optional `domain`. Field arrays
are sorted unique root identifiers, at most 128 entries; required fields are a
subset. Field-only policies can constrain other unsafe JSON routes or empty
body-none routes, including other credential modes. Opaque/multipart requests are
unsupported rather than an exemption from declared field constraints.

A scope binding requires authorized service-token transport and `pep-mutation`.
POST uses a bounded original JSON body with an allowed, required parent field and
no caller-assigned identity. PATCH/DELETE use exactly one fixed-origin ordinary
GET preflight after the original mutation receipt allows: the looked-up identity
must equal the validated path variable and its parent must occur in the same
action's complete scope. PATCH disallows both identity and parent writes; DELETE
is body-none with an explicit empty field allowlist. The lookup has its own
bounded response size (at most 1 MiB), fixed canonical query and one declared path
variable. It never requires an additional LIST/VIEW permission or forwards caller
projection/query choices into lookup.

The binding serializes `source`, `domain`, `identityField`, `parentField`, optional
`pathVariable`, `lookupPathTemplate`, `lookupQuery`, `maxLookupBytes`, then
`invariants`, then optional `denialResponse`. Its three exact invariant flags are `parentImmutableInDomain`,
`serverAssignedIdentityInDomain`, and `pepOnlyUntrustedWriters`, all true. These
attest an established, reviewed normal-writer contract; they are not DB guarantees
or new business constraints. Offline administrative reparent/ID restore is
excluded during live requests. Mutable or unqualified profiles must not activate.

Lookup-only optional `denialResponse` reuses the strict constant JSON
`status`/`body` shape, requires status404 declared in `response.errorStatuses`, and
is at most4 KiB. The PEP uses the same configured status/body/public headers for
a well-formed foreign-parent denial and an admitted native lookup404, avoiding
an existence oracle. Without this policy, native lookup404 retains its admitted
backend response. Empty scope and create denials remain403;
malformed lookup, expiry and dependency failures retain their own behavior. The
catalog owns the concrete body; no application-specific shape is hardcoded.

`pep-mutation` uses mutation=true, json grammar, a constant collection resource,
rowKey equal to parentField, allowedFields containing only that parent, configurable
maxIds1..5000 and the fixed lower-ASCII token domain1..256 bytes. Only tokenLength
and tokenFormat are admitted from the native READ additions: no carrier/header,
reference, filter/sort/projection/pagination/context or READ expression/URL budget.
It reuses `recordScope.ids` and `recordScope.digest`, complete fenced pages,
48 KiB scope bytes, resolved contexts and the existing exact action/resource and
nanosecond agreement/PEP leases. An empty scope denies at the PEP before lookup.
The PDP does not turn read authority into mutation authority.

Any scopeBinding opts the complete provider catalog into domain coverage. Every
unsafe capability, including disabled entries and every credential mode, must
declare fieldConstraints with a nonempty domain. Binding and constraint domains
must match; every unsafe route into a protected domain requires its supported
binding. Grant validates the complete set at staging and rechecks the inventory
inside publication/activation transactions. This derives only from the complete
authenticated catalog, not path/alias inference or a second manifest, environment
setting or domain registry. Owners still must attest that route/alias domains
match real backend semantics.

The PEP rechecks original receipt, credential, catalog and cancellation deadlines
before lookup and final dispatch. Native backend validation and transactions
remain authoritative for business effects. No new lock, ID registry, transaction
or general atomicity guarantee is introduced. Once dispatched, a timeout,
projection failure or expired lease is an UNKNOWN outcome: do not assert rollback
or automatically retry the write. Optional POST/PATCH root projection prevents
implicit full-native-record disclosure; DELETE projection remains unsupported.

### Bounded scalar data criteria

Root optional `dataConditions` follows `responseProjection` in typed catalog
order. Its fields are optional `filterParameter`, optional `allowedFields`,
`maxFilterBytes`, `maxExpressions`, `rules`, optional `denialResponse`, then
optional `sortParameter` (last). An explicit sort name falls back to the scope
sort name when omitted; two nonempty names must match. Without scope, signed
sorting uses `allowedFields`; no backend sort key is invented.
It requires GET/authorized/service-token/body-none and explicit projection, and
excludes mutations, batches and expansion. Rules are ANDed in declared order;
there are1..200 rules within the declared expression budget and1..65536 complete
predicate bytes. All applicable scope and data budgets apply: for example two
scope leaves plus one criterion leave at most197 client leaves under a200 budget.

Each rule serializes `field`, `operator`, `source`, optional raw JSON `value`,
`parameter`, raw JSON `defaultValue`, then `format`. Only root scalar fields and
string/bool literal values are supported; bool uses eq/ne, strings use lexical
eq/ne/lt/lte/gt/gte. Query sources are optional, bounded, nonrepeated text with an
explicit criterion mapping. Request-time sources use `rfc3339Nano` or `utcMillis`
(`2006-01-02 15:04:05.000Z`). The PEP captures/resolves time and query defaults once
per request, not once per row; missing query without a default denies, while an
explicit empty-string default remains distinguishable from omission. There is no
date interpreter, numeric rule, join, function, nested rule field or business
permission composition.

Native scope contextParameters stays empty. An extra ordinary query parameter is
admitted only when a query-source criterion consumes it; it cannot collide with
filter/sort/projection/page/carrier roles. Scoped criteria reuse the exact scope
filter parameter and whitelist (omitted or identical); without scope, the policy
must declare its client field whitelist and filter/projection/source roles.
Only separately declared bounded uint/bool page options are additionally admitted.
Declared sorting is optional bounded nonrepeated text. This supports profile-bound context
filters without a blanket context escape hatch.

Client filter/sort whitelist entries may name ordinary dotted paths explicitly,
using the same identifier-segment syntax as projection paths. Unlike object-root
output projection, a root filter whitelist entry does not grant descendants: the
PEP matches each complete declared field path exactly. No wildcard, array index,
modifier, function or macro is implied. `rowKey`, private carrier name and binding
selectors remain root-only; criterion rule fields remain scalar root identifiers.
Application catalogs own the concrete nested paths and backend qualification.

Query parameters may append `omitFromUpstream` (optional bool, last after
`repeated`) to declare an authorized GET routing hint. The hint remains optional,
nonrepeated and subject to its normal bounded scalar validation, but has no data
selection role. Its name cannot collide case-insensitively with public aliases,
filter/sort/projection/page/carrier/criterion or resource-selector roles. The
original complete query, including the hint, remains receipt-bound; only the
private upstream hop drops the explicitly declared hint after authorization.
This is not a blanket allowance for arbitrary context or unknown query keys.

The PEP sends list criteria before native count/page, fetches criterion fields
internally, checks the original root or every native list item using the same
resolved values, and strips internal fields during projection. A failing list row
rejects the whole response—never row dropping or count repair. Optional denial
metadata is status403/404 plus a duplicate-free constant JSON object of at most
4096 bytes; it can define a root denial shape. Backend errors retain existing
response.errorStatuses behavior. Grant validates and binds this metadata only;
it does not evaluate data rules or combine them into subject permissions.

Only the new raw `value`, `defaultValue` and denial `body` metadata is normalized
semantically at JSON marshal/decode boundaries: duplicate/null/invalid-UTF8 input
rejects, object keys are sorted, and numbers retain exact decimal spelling rather
than passing through floating point. HTML reescaping and equivalent JSON Unicode
spellings do not alter pins; literal backslash-u text remains text. The existing
typed catalog keeps Go field order and separator escaping, while the existing
sorted contract serializer uses UTF-8 separators. Older metadata omissions and
serializer conventions are unchanged.

New raw metadata emits actual Unicode separators as explicit ASCII `\u2028` and
`\u2029` escapes before any outer typed catalog encoder. This is a protocol byte
rule, not a toolchain default: JSON v1 preserves raw fragments while JSON v2 can
re-escape them. Direct raw-codec byte goldens and full typed-catalog byte fixtures
must agree under both modes; contract JSON still uses its existing pair-aware
UTF-8 separator conversion. Literal backslash-u text is never reinterpreted.
The CI engine matrix compiles the actual dependency-free production catalog
types/codecs and byte tests directly, without replacement types or copied codec
implementations. This verifies both protocol engines; it does not claim that
the complete service can disable JSON v2 when its SDK/SQLite dependencies import
JSON v2 packages.

## Read-only field visibility metadata

Optional `responseProjection.fieldVisibility` follows `queryParameter` in typed order. Entries are `{field, publicField, subjectField}` with exact keys. When present there are1..64 sorted unique targets, each an EXACT allowed projection field; all new paths use ordinary identifier segments, at most512bytes/16segments. Wildcards, modifiers, null/empty/unknown/aliased entries, duplicate targets and ancestor/descendant target overlaps with other projected fields reject. Existing unrelated path limits are unchanged.

This is GET/body-none projection only on the existing service-token path. It does not introduce a forward-user projection exception or constrain unrelated native writes in a mixed catalog. A private facade may receive a server-owned original-Authorization forwarding header while the backend's ordinary service credential enforces technical ingress; that credential is never the actor for visibility. Verified-original-user proof, private origin and forwarding-header ownership are additionally enforced by the PEP deployment, not created by these metadata fields.

The PEP evaluates each target against the original raw record: exact boolean true at `publicField`, OR exact match of `subjectField` to the verified ORIGINAL namespaced external subject. Missing/null/wrong types do not grant visibility; helpers do not automatically become output fields. No Grant internal ID, service identity, guessed legacy ID or manager exception substitutes for that proof. Helpers remain internal unless independently admitted/requested. Metadata is digest-bound and omitted on old catalogs; JSON v1/v2 legacy byte rules remain unchanged. The [private membership selector](membership-selection.md) is separate IDs-only trusted-PEP plumbing, not userinfo or a public directory API.
