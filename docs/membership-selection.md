# Private membership-ID selection

`POST /api/v2/providers/{providerId}/authz/membership-selection` is private trusted-PEP plumbing, not a public directory API or userinfo source. It requires the existing app-auth key and trusted gateway identity assertion/key. Grant resolves that original principal through its existing identity link; it does not authenticate an external IdP or accept a body-selected actor. Deployment must isolate the native origin behind the configured PEP.

## Startup policy and wire

Configure `GRANT_MEMBERSHIP_SOURCE_PROVIDER`, `GRANT_MEMBERSHIP_SOURCE_ISSUER`, and `GRANT_MEMBERSHIP_SOURCE_COLLECTION_ID` to an exact existing identity namespace. Provider absent disables selection. A configured source requires the independent trusted gateway key. Source selection is server-owned, not request data; changing it requires restart. Actor identity namespace and target namespace may differ; their existing links must be established, never guessed from email, display name or internal user ID.

Optional `GRANT_MEMBERSHIP_SOURCE_SUBJECT_PREFIX` (default empty, at most 256 UTF-8 bytes) selects an existing qualified-subject profile within that exact namespace. The query matches this fixed prefix literally, including `%` and `_`, and projects its nonempty suffix as the canonical target subject **before** intersecting complete resource authority and optional client IDs. Stripping one fixed prefix is injective within the exact identity tuple. It creates no alias, identity link or user; actor resolution still uses the complete original verified identity. The importer/deployment must prove that the chosen suffix equals its resource-row and external directory subject ID. No request can choose a prefix, and other realms sharing a suffix do not qualify. Empty prefix retains ordinary unqualified identity behavior.

Request fields:

- `action` and `resource` (`provider`, `type`, `id`): the existing original checked action/resource tuple.
- Required `scope`: `static` for exact VIEW authority, `full` for complete row-resource authority.
- Optional `selectedOrganizationId`: narrows TARGET membership only, not actor context.
- Optional `subjectIds`: external IDs to intersect; absent means no additional filter, `[]` means empty, null is invalid.
- Optional `requireSharedOrganization`: boolean, default `true`; explicit `false` removes only the shared-organization data filter, never original action/resource authority. Null/nonboolean values reject. The trusted facade derives this filter from the original route's data-selection contract, not arbitrary public input.

The trusted facade/PEP must derive tuple/scope from the original approved catalog route, never arbitrary public body fields. No new action, LIST permission, member-management or platform grant is created. Preserve original `X-Organization-ID` if present; if absent, Grant reuses active original-user contexts (max1000), one validation time and one fence. The target selector never becomes that header or creates actor membership.

Static scope checks the exact existing resource and yields singleton authority. Full scope uses the existing complete resource evaluator in 1000-ID pages; it never turns a coarse collection allow into global shared-org enumeration. The complete authority set is intersected before membership selection. All contexts, action checks, identity mapping and memberships share the same fenced read; writes/budget/lease expiry fail closed rather than returning a partial set.

Result fields are `subjectIds`, `memberships`, `pepPolicyRevision`, `issuedAt`, and `expiresAt`. IDs are sorted distinct external subjects. `memberships` maps organization ID to sorted subject-array indices, so no profile data or repeated subject strings are needed to reconstruct membership arrays. Return at most5000 subjects and48KiB for the complete result; overflow is503, not truncation. Empty result is explicitly `[]`/`{}`. Expiry is at most5s and no later than current PEP/contributing agreement expiry; callers must also retain verified original credential lifetime and request binding.

## Membership and lifecycle

A selected target must have an existing user/identity link in the configured namespace and belong to the complete checked original row authority. By default it must additionally share a current active membership in an active organization with the original active actor. With `requireSharedOrganization:false`, an already-authorized foreign or no-organization target is retained; a no-organization target has no membership entries. This is a query data filter, not permission or service-wide enumeration. Selected organization still additionally constrains the target's current membership, even when the actor is not a member of that organization. Principal/profile IDs are never assumed equal to internal Grant IDs. Separate issuer/provider/collection namespaces do not merge. Actor identity, active-state, original context and action checks are unchanged.

Target `users.active` is not a directory deletion rule: inactive targets remain selectable. Physically missing users/mappings are absent. Revoked memberships are not resurrected. Membership projection retains current target memberships even for inactive organizations, provided another shared active organization establishes visibility. This explicit current-membership/active-shared-org adaptation needs the importer's legacy correspondence; it does not reconstruct removed authentication arrays in a data backend. No organization-parent or descendant authority is inferred.

Grant supplies IDs/membership facts only. Profile query/filter/sort/count/page and legacy result mapping remain their owning services' work. Never fetch a profile page and repair permissions/counts afterward, substitute client IDs for authority, or turn missing/failed/overflow eligibility into an empty success. Cross-source/public API compatibility requires the actual private-ingress, mapping and consumer proof; native tests alone do not establish it.

## Explicit organization-independent permission

A verified active user without an organization is not implicitly authorized. An operator can persist a narrow permission through master-only, closed JSON `PUT /ops/authenticated-user-action-policies`:

```json
{"providerId":"records","actionId":"records.person.view","resourceType":"person","selectionMode":"static","state":"active"}
```

The exact provider/action/resource-type/mode key is live Grant permission, not startup configuration, catalog metadata or request-selected identity. Enabling requires the referenced active provider and its declared action. Repeat with `state:"disabled"` to revoke; mutation increments existing provider PEP revisions in the same transaction, so callers refresh their policy/catalog proof. The result repeats the policy with `updatedAt` and `updatedBy`. No policies are seeded automatically.

Static permission admits only the checked target ID for the original active mapped user; ordinary source mapping/target existence/client and target-organization filters still apply. `requireSharedOrganization:false` remains necessary when the original detail operation does not require shared membership. Full permission is **collection admission only**, not a global row grant: existing per-organization complete row scope remains unchanged, and a user with zero organizations receives a complete empty selection. No matching mode/action/type permission means no organization-independent grant. Disabled/unmapped users and invalid explicit actor contexts are denied.

Root USER decisions use the same policy: static requires an actual signed `pathSegment` extractor and root-record projection; full requires a signed constant collection extractor and list projection. Both require authorized projected GET/service-token shape. These decisions keep the original subject and must not borrow an application owner organization. Native role APIs, hierarchy semantics, profile writes and field visibility are not broadened. Policies are included in native schema/checksum/backup/restore evidence.

## Explicit delegation of an authorization-query carrier

An operator may add `delegatedAuthorizationCapabilityId` to the existing **full** action-policy PUT to select one exact active catalog capability that delegates authorization queries. Default empty means no carrier permission; omission clears it. The referenced provider/action must exist before enabling, but the catalog may be published later. Admission always checks the current active catalog and current PEP revision, so refresh catalog proofs after policy changes.

This separate carrier path accepts only the bounded fixed POST/trusted-identity/JSON/constant-resource shape described in the schema documentation, never an arbitrary POST selected by structure alone. The ID, active policy and signed catalog contract must match. The operator attests the backend delegation; no new anonymous mode, service actor, fake organization, provider-specific path or catalog/body wire field is added. The existing GET projection policy is not generalized to business writes.

Carrier admission only allows invocation. The native handler still validates the original verified active mapped user, original body action/resource/static-or-full, complete scoped row authority, target/client filters, fence and expiry. An outer collection action remains the outer action even when the inner request is a VIEW. Carrier allowance does not authorize a denied static target or a different body action, and a zero-organization full selection remains empty.
