# Task delegation: v0.14.0

Off unless all four settings are present: GRANT_DELEGATION_ISSUER, GRANT_DELEGATION_INTROSPECTION_URL, GRANT_DELEGATION_CLIENT_ID and GRANT_DELEGATION_CLIENT_SECRET. The last two authenticate Grant with HTTP Basic, not the worker. Pin a trusted issuer and its HTTPS RFC 7662 endpoint; HTTP loopback is for development. No discovery or caller-supplied endpoint.

Register **only** confidential client_credentials-only identities. The issuer must prohibit mixed grants, exchanges, refresh issuance, converting existing clients and client ID recycling. Only the dedicated access token may return active=true; refresh, ID and other tokens must not. token_type_hint is not enforcement. If these guarantees cannot be established, leave this feature disabled. Standard active/client_id/single aud/exp are checked online every call; iss must match when present. No grant_type extension, scope inference or sub equality. Bearer theft is not prevented by this profile.

1. Master POST /api/v1/admin/delegation-clients with issuer, clientId, organizationId, applicationId, providerId, audience → 201 registrationId. The approved worker is explicitly linked to a ready confidential application with explicit consent. It is not the interactive login client. DELETE same path /{registrationId} retires it permanently; provision a new client ID and registration for replacement.
2. User Bearer and X-Organization-ID: POST /api/v1/orgs/{organizationId}/delegations → 201 delegationId. Body example:

    {"registrationId":"REG","expiresAt":"2030-01-01T00:00:00Z","permissions":[{"action":"operable.row.read","resource":{"provider":"operable","type":"row","id":"allowed"}}]}

   One provider per reference, 1–1000 exact tuples. DELETE same path /{delegationId} as the owner revokes it. Revoking the underlying consent also invalidates it.
3. PEP sends worker Authorization: Bearer, X-Grant-App-Auth-Key and X-Organization-ID to POST /api/v2/providers/operable/authz/delegated-check on voter or learner. Configure an active user-mode PEP with GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID. Body:

    {"delegationId":"REF","action":"operable.row.read","resource":{"provider":"operable","type":"row","id":"allowed"}}

   Execute only on HTTP 200 and allowed:true. Recheck before access and publication. No fallback to master, app-less or trusted-app decisions. User account state is Grant-local at execution, not fresh online user IdP status. A remote status check and the fenced Grant read are not a distributed transaction. Bind actual object ownership and requests at the enforcement boundary; do not log or forward tokens.

## Local integration only

Set the four variables above for the external loopback introspection server, plus SSL_CERT_FILE (PEM for local TLS), GRANT_LOCAL_ACTOR_CLIENT_ID and GRANT_LOCAL_AUDIENCE. Use only disposable credentials. Set GRANT_LOCAL_STOP_FILE to a new absent path. Run from repository root:

    GRANT_LOCAL_DELEGATION=1 go test -count=1 -v ./internal/api -run '^TestDelegationLocalHTTP$' -timeout 7m

Use the printed registrationId and main/learner URLs. Synthetic user Bearer fixture-token, organization conalog-grant, application executor, provider operable, PEP key fixture-app-key. Use the JSON above with the real returned IDs and a future expiry. Only service introspection uses the external server. Create the stop file to close the fixture or wait five minutes. No production traffic.
