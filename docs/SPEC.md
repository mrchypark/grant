# Grant Specification

`grant` is a Go 1.27.5 multi-tenant authorization service acting as a Policy Decision Point (PDP) and Policy Administration Point (PAP), backed by [Rhiza](https://github.com/mrchypark/rhiza) native Go storage (version pinned in [go.mod](../go.mod)) without cgo.

> This document is the unified specification derived from the `mrchypark/grant` Go codebase. Detailed references live in [architecture.md](architecture.md), [authorization-model.md](authorization-model.md), [database-schema.md](database-schema.md), [runtime-modes.md](runtime-modes.md), [api-lifecycle.md](api-lifecycle.md), [http-capabilities.md](http-capabilities.md), [management-api.md](management-api.md), [provider-user-authorization.md](provider-user-authorization.md), [admin-ui.md](admin-ui.md), and [backup-restore.md](backup-restore.md).

---

## 1. System Scope and Core Boundaries

1. **Authorization, Not Identity Provider**: `grant` does not issue user logins or act as an OIDC/OAuth2 IdP. External identity tokens are verified locally via a configured JWKS endpoint (`GRANT_JWT_JWKS_URL`, `GRANT_JWT_ISSUER`, `GRANT_JWT_AUDIENCE`, optional `GRANT_JWT_CLIENT_ID`).
2. **Tenant and Legal Entity Separation**: `organizations.id` is the canonical tenant and authorization key. Legal/business counterparty identifiers live separately in `parties` and `organization_party_links`.
3. **Coarse Allow/Deny Evaluation**: Public authorization APIs evaluate `(subject, action, provider_id, resource_type, resource_id)` and return binary allow/deny decisions. Requests containing `resource.view` (including `null`) are rejected with `400 Bad Request`.
4. **No External Resource Ownership or Unbounded List**: `grant` does not store external provider resources or FK-validate external `(resource_type, resource_id)` pairs. External services register their `provider_id` and `actions` through standard admin APIs and pass candidate resource IDs to `filter` endpoints.
5. **No Raw SQL Exposure**: The public HTTP API never exposes raw SQL. Remote SQL transport (`GRANT_RUNTIME_BIND_ADDR`) is an authenticated private listener protected by `GRANT_REMOTE_API_SECRET` (for voter writes/queries) or `GRANT_READ_FENCE_KEY` (for learner read-fence verification).

---

## 2. Runtime Architecture and Storage

`grant` uses Rhiza's consensus and replicated object-store architecture:
- **`voter`**: Consensus-voting node with full read, write, migration, and admin capabilities.
- **`learner`**: Non-voting read-only replica that syncs from voters/object store and serves only `/healthz`, `/readyz`, `/api/v2/http-capabilities/catalog/{providerId}`, `/api/v2/http-capabilities/decide`, `/api/v2/grpc-capabilities/catalog/{providerId}`, `/api/v2/grpc-capabilities/decide`, `/api/v1/authz/{check,batch-check,filter}`, `/api/v1/application-authz/{check,batch-check,filter}`, and `/api/v2/providers/{providerId}/authz/{batch-check,filter,delegated-check}` (returning `503` for voter-only routes). Passive learners may also enable the native gRPC PDP listener (`GRANT_PDP_GRPC_LISTEN_ADDR`); see [learner-pdp-grpc.md](learner-pdp-grpc.md).

### 2.1 Binaries (`cmd/`)

| Binary | Purpose | Source |
|---|---|---|
| `grant` | HTTP server (`voter` or `learner`) and CLI migration/restore | [cmd/grant/main.go](../cmd/grant/main.go) |
| `grant-admin` | Standalone Admin UI server | [cmd/grant-admin/main.go](../cmd/grant-admin/main.go) |
| `grant-management-catalog` | Emits the management route registry / action catalog | [cmd/grant-management-catalog/main.go](../cmd/grant-management-catalog/main.go) |

### 2.2 Runtime Modes and Read Consistency

- **`GRANT_RUNTIME_MODE`**: `embedded` | `remote` | `split`
- **`GRANT_LOCAL_NODE_ROLE`**: `voter` | `learner`
- **`GRANT_READ_CONSISTENCY`**: `local` (default), `strong` (linearizable), `prefer-strong` (linearizable with fallback to `local` on `rhiza.ErrNotReady`, `rhiza.ErrQuorumUnavailable`, `rhiza.ErrDurabilityUnavailable`, `context.DeadlineExceeded`, or `"unavailable:"` prefix). HTTP `?consistency=strong` is supported on `GET` routes and `/api/v1/authz/*`; `/api/v1/me` additionally accepts `?consistency=local` and `?consistency=prefer-strong`. Application, provider-user, and capability decision routes always use `strong`.
- **Cluster Peer Identity**: `rhiza.Member` carries public `PublicKey` (base64); each voter's private `PeerToken` is loaded separately via `RHIZA_PEER_TOKEN` / `GRANT_RHIZA_CONFIG_JSON` and forbidden on learners.

---

## 3. Authentication & Security Keys

1. **Key Separation** ([internal/grant/config.go](../internal/grant/config.go)):
   - `GRANT_MASTER_KEY` (`x-grant-master-key`): Required (placeholder `"dev-only-master-key"` rejected). Protects `/api/v1/admin/*`, `/api/v1/authz/*`, and `/ops/*`.
   - `GRANT_APP_AUTH_KEY` (`x-grant-app-auth-key`): Required, must differ from `GRANT_MASTER_KEY`. Protects `/api/v1/application-authz/*`, `/api/v2/providers/{providerId}/authz/{batch-check,filter,delegated-check}`, `/api/v2/http-capabilities/catalog/{providerId}`, `/api/v2/http-capabilities/decide`, `/api/v2/grpc-capabilities/catalog/{providerId}`, and `/api/v2/grpc-capabilities/decide`.
   - `GRANT_REMOTE_API_SECRET` / `GRANT_READ_FENCE_KEY`: ≥32 bytes, protecting voter runtime transport and learner read-fence checks.
2. **JWT/JWKS Verification** ([internal/grant/config.go](../internal/grant/config.go), [internal/grant/auth_external.go](../internal/grant/auth_external.go), [internal/grant/auth_jwks.go](../internal/grant/auth_jwks.go)):
   - `grant` verifies `Authorization: Bearer <jwt>` tokens locally against `GRANT_JWT_JWKS_URL` (`RS256`, `ES256`, `EdDSA`), validating `exp`, `nbf`, `iss` (`GRANT_JWT_ISSUER`), `aud` (`GRANT_JWT_AUDIENCE`), `sub`, and `client_id`/`azp` (using `GRANT_JWT_CLIENT_ID` as an optional fallback when both `client_id` and `azp` are empty).
   - `GRANT_JWT_AUDIENCE` is a comma-separated list of exact matches. Grant trims surrounding whitespace from each configured entry and rejects empty entries. If no JWT `aud` matches, verification fails. If several match, `TokenAudience` records the first match in configuration order. The JWT verification cache key includes the entire ordered list.
   - Use one trust boundary only: the same list applies to management APIs. Do not pass MCP tokens through to downstream services. Delegation still requires a single audience matching its separate registration.
   - `GRANT_JWT_JWKS_URL` requires HTTPS for non-loopback hosts. `GRANT_JWT_JWKS_CACHE_TTL_SECONDS` controls the JWKS cache TTL (default `300`).
   - `GRANT_TRUSTED_GATEWAY_KEY` and `GRANT_AUTH_PROVIDER` modes (`goauthy`, `oidc`/`rauthy` introspection, `pocketbase`, `external-check`) are not supported.

---

## 4. Data Model & Migrations

Canonical schema ([store_schema.sql](../internal/grant/store_schema.sql), [store_indexes.sql](../internal/grant/store_indexes.sql), [store_schema.go](../internal/grant/store_schema.go)) applies 11 named Rhiza migrations:
- Base canonical tables, indexes, and restore activation (`v1`–`v3`)
- Qualified Goauthy identities (`v4`), independent Policy Enforcement Point (PEP) identities (`v5`), PEP authorization policy (`v6`)
- Authz lookup indexes (`v7`: `idx_organization_memberships_user_org_status`, `idx_group_memberships_member_group`, `idx_role_bindings_resource_lookup`, `idx_role_actions_action_role`)
- Drop retired `patch_data_authority` tables (`v8`)
- Add gRPC capability catalogs (`v9`), task delegations (`v10`), and provider authz projection (`v11`)

---

## 5. Deployment Contract

- **Container** ([Dockerfile](../Dockerfile)): `golang:1.27.5-bookworm` builder (`CGO_ENABLED=0`), `alpine:3.21` runtime (`USER 10001:10001`), ports `8080/tcp` and `8100/udp`.
- **Kubernetes**: 3-voter `StatefulSet` sharing an S3-compatible object store (`RHIZA_OBJSTORE_DURABILITY=before-ack`), with optional `learner` sidecars.

### Organization role bindings GET

`GET /api/v1/orgs/{organizationId}/bindings` accepts `consistency`, optional
`limit` (1–200, default 200) and optional opaque `cursor` (1024 bytes max).
Returns 200 with `{"items":[...],"nextCursor":"..."}` instead of an array;
omit `nextCursor` at end. Require organization match and
`organization.permission.manage` per request. SQL filters by subject
organization, seeks by `created_at DESC, id ASC` and fetches at most
`limit + 1` rows. See [management contract](management-api.md#organization-role-binding-pages).
