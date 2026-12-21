package grant

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// PartitionPDPConfig configures a voter-free, user-mode PolicyDecisionPoint
// backed by a PartitionLearner and a standalone JWKSVerifier.
type PartitionPDPConfig struct {
	PEPClientID  string
	MaxStaleness time.Duration
}

// PartitionPDP evaluates HTTP/gRPC capability catalogs, decisions, and
// user-mode batch checks purely against the PartitionLearner's in-memory SQLite
// projection without calling a voter on the request path.
type PartitionPDP struct {
	learner  *PartitionLearner
	verifier *JWKSVerifier
	cfg      PartitionPDPConfig
}

// NewPartitionPDP constructs a PartitionPDP.
func NewPartitionPDP(learner *PartitionLearner, verifier *JWKSVerifier, cfg PartitionPDPConfig) (*PartitionPDP, error) {
	if learner == nil {
		return nil, fmt.Errorf("partition learner is required")
	}
	if learner.ProviderID() == "grant-management" {
		return nil, fmt.Errorf("partition PDP does not support grant-management platform provider")
	}
	if verifier == nil {
		return nil, fmt.Errorf("JWKS verifier is required")
	}
	if cfg.MaxStaleness <= 0 {
		cfg.MaxStaleness = 30 * time.Second
	}
	return &PartitionPDP{learner: learner, verifier: verifier, cfg: cfg}, nil
}

func (p *PartitionPDP) checkFreshAndProvider(provider string) error {
	if provider != p.learner.ProviderID() {
		return serviceError(403, "forbidden: provider partition mismatch")
	}
	if !p.learner.IsFresh(p.cfg.MaxStaleness) {
		return serviceError(503, "unavailable: partition projection is stale")
	}
	return nil
}

func (p *PartitionPDP) activeUserPEP(ctx context.Context) (ProjectedPEPClient, error) {
	pepID := strings.TrimSpace(p.cfg.PEPClientID)
	if pepID == "" {
		return ProjectedPEPClient{}, serviceError(503, "unavailable: PEP client ID is not configured")
	}
	pep, _, err := p.learner.GetPEPClient(ctx, pepID)
	if err != nil {
		return ProjectedPEPClient{}, serviceError(503, "unavailable: PEP client lookup failed")
	}
	if pep == nil || !pep.Active {
		return ProjectedPEPClient{}, serviceError(403, "forbidden: PEP client is not active")
	}
	if pep.AuthorizationMode != "user" {
		return ProjectedPEPClient{}, serviceError(412, "precondition failed: partition PDP only supports user authorization mode")
	}
	if pep.PolicyRevision <= 0 {
		return ProjectedPEPClient{}, serviceError(503, "unavailable: invalid PEP policy revision")
	}
	return *pep, nil
}

func (p *PartitionPDP) resolveLocalUser(ctx context.Context, identity ExternalIdentity, org string) (string, error) {
	org = strings.TrimSpace(org)
	if org == "" {
		return "", serviceError(400, "organizationId is required")
	}
	res, err := p.learner.Query(ctx, "local",
		`SELECT allow, payload_json FROM provider_authz_projection
		 WHERE entry_kind='user_identity' AND partition_id=? AND subject_id=? LIMIT 1`,
		p.learner.ProviderID(), identity.ExternalUserID)
	if err != nil {
		return "", serviceError(503, "unavailable: identity projection lookup failed")
	}
	if len(res.Rows) == 0 {
		return "", serviceError(403, "forbidden: local user identity not found")
	}
	if res.Rows[0][0] != int64(1) {
		return "", serviceError(403, "forbidden: local user is inactive")
	}
	raw, ok := res.Rows[0][1].(string)
	if !ok {
		return "", serviceError(503, "unavailable: invalid identity projection payload")
	}
	var payload struct {
		UserID string `json:"userId"`
		Active bool   `json:"active"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil || payload.UserID == "" {
		return "", serviceError(503, "unavailable: invalid identity projection payload")
	}
	if !payload.Active {
		return "", serviceError(403, "forbidden: local user is inactive")
	}
	memRes, err := p.learner.Query(ctx, "local",
		`SELECT allow FROM provider_authz_projection
		 WHERE entry_kind='org_membership' AND partition_id=? AND organization_id=? AND subject_id=? AND allow=1
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection o
		     WHERE o.entry_kind='org_status' AND o.partition_id=? AND o.organization_id=? AND o.allow=1
		   )
		 LIMIT 1`,
		p.learner.ProviderID(), org, payload.UserID, p.learner.ProviderID(), org)
	if err != nil {
		return "", serviceError(503, "unavailable: membership projection lookup failed")
	}
	if len(memRes.Rows) == 0 {
		return "", serviceError(403, "forbidden: local user is not an active member of an active organization")
	}
	return payload.UserID, nil
}

func (p *PartitionPDP) isActionAllowed(ctx context.Context, userID, org, actionID, resourceType, resourceID string) (bool, error) {
	now := time.Now().UTC()
	res, err := p.learner.Query(ctx, "local",
		`SELECT valid_from, valid_until FROM provider_authz_projection rb
		 WHERE rb.entry_kind='role_grant'
		   AND rb.partition_id=?
		   AND rb.organization_id=?
		   AND rb.action_id=?
		   AND rb.resource_type=?
		   AND rb.resource_id=?
		   AND rb.allow=1
		   AND (
		     (rb.subject_type='user' AND rb.subject_id=?) OR
		     (rb.subject_type='organization' AND rb.subject_id=?) OR
		     (rb.subject_type='group' AND EXISTS (
		       SELECT 1 FROM provider_authz_projection gm
		       WHERE gm.entry_kind='group_membership'
		         AND gm.partition_id=?
		         AND gm.organization_id=?
		         AND gm.subject_type=rb.subject_id
		         AND gm.subject_id=?
		         AND gm.allow=1
		     ))
		   )
		   AND EXISTS (
		     SELECT 1 FROM provider_authz_projection ps
		     WHERE ps.entry_kind='provider_status' AND ps.partition_id=? AND ps.allow=1
		   )`,
		p.learner.ProviderID(), org, actionID, resourceType, resourceID,
		userID, org, p.learner.ProviderID(), org, userID, p.learner.ProviderID())
	if err != nil {
		return false, serviceError(503, "unavailable: authorization projection query failed")
	}
	for _, row := range res.Rows {
		if rowWindowValid(row[0], row[1], now) {
			return true, nil
		}
	}
	return false, nil
}

func pepLease(provider string, pep ProjectedPEPClient, ttl time.Duration) (time.Time, time.Time, error) {
	now := time.Now().UTC()
	var validUntil *string
	if pep.ValidUntil != nil && *pep.ValidUntil != "" {
		validUntil = pep.ValidUntil
	}
	exp, err := grpcPEPLeaseExpiry(ProviderPepClient{
		ProviderID: provider, PepClientID: pep.PepClientID,
		AuthorizationMode: pep.AuthorizationMode, Lifecycle: pep.Lifecycle,
		PolicyRevision: pep.PolicyRevision, ValidUntil: validUntil,
	}, now, ttl)
	return now, exp, err
}

func decodeProjectedCatalog[T any](ctx context.Context, learner *PartitionLearner, entryKind, provider string, pep ProjectedPEPClient) (*ProjectedHTTPCatalog, []T, time.Time, time.Time, error) {
	cat, _, err := learner.getActiveCatalog(ctx, entryKind, "local")
	if err != nil {
		return nil, nil, time.Time{}, time.Time{}, serviceError(503, "unavailable: capability catalog read failed")
	}
	if cat == nil {
		return nil, nil, time.Time{}, time.Time{}, serviceError(404, "active capability catalog not found")
	}
	if cat.Generation <= 0 || cat.CatalogDigest == "" {
		return nil, nil, time.Time{}, time.Time{}, serviceError(503, "unavailable: invalid projected capability catalog metadata")
	}
	var caps []T
	if err := json.Unmarshal([]byte(cat.CanonicalJSON), &caps); err != nil {
		var wrapped struct {
			Capabilities *[]T `json:"capabilities"`
		}
		if err2 := json.Unmarshal([]byte(cat.CanonicalJSON), &wrapped); err2 != nil || wrapped.Capabilities == nil {
			return nil, nil, time.Time{}, time.Time{}, serviceError(503, "unavailable: invalid projected capability catalog")
		}
		caps = *wrapped.Capabilities
	}
	now, exp, err := pepLease(provider, pep, 30*time.Second)
	if err != nil {
		return nil, nil, time.Time{}, time.Time{}, err
	}
	return cat, caps, now, exp, nil
}

func (p *PartitionPDP) httpCatalogWithPEP(ctx context.Context, provider string, pep ProjectedPEPClient) (ActiveHttpCapabilityCatalog, error) {
	return buildActiveHTTPCatalogWithPEP(ctx, p.learner, provider, pep)
}

func buildActiveHTTPCatalogWithPEP(ctx context.Context, learner *PartitionLearner, provider string, pep ProjectedPEPClient) (ActiveHttpCapabilityCatalog, error) {
	cat, caps, now, exp, err := decodeProjectedCatalog[HttpCapability](ctx, learner, "http_capability_active", provider, pep)
	if err != nil {
		return ActiveHttpCapabilityCatalog{}, err
	}
	return ActiveHttpCapabilityCatalog{
		SchemaVersion: 1, ProviderID: provider, PepClientID: pep.PepClientID,
		AuthorizationMode: pep.AuthorizationMode, PEPPolicyRevision: pep.PolicyRevision,
		Generation: uint64(cat.Generation), CatalogDigest: cat.CatalogDigest,
		Capabilities: caps, IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: exp.Format(time.RFC3339Nano),
	}, nil
}

// BuildActiveHTTPCatalog returns the active user-mode HTTP capability catalog
// envelope (with PEP metadata and lease bounds) for this learner's provider.
func (p *PartitionLearner) BuildActiveHTTPCatalog(ctx context.Context, pepClientID string) (ActiveHttpCapabilityCatalog, error) {
	pepID := strings.TrimSpace(pepClientID)
	if pepID == "" {
		return ActiveHttpCapabilityCatalog{}, serviceError(503, "unavailable: PEP client ID is not configured")
	}
	pep, _, err := p.GetPEPClient(ctx, pepID)
	if err != nil {
		return ActiveHttpCapabilityCatalog{}, serviceError(503, "unavailable: PEP client lookup failed")
	}
	if pep == nil || !pep.Active {
		return ActiveHttpCapabilityCatalog{}, serviceError(403, "forbidden: PEP client is not active")
	}
	if pep.AuthorizationMode != "user" {
		return ActiveHttpCapabilityCatalog{}, serviceError(412, "precondition failed: partition learner only supports user authorization mode")
	}
	if pep.PolicyRevision <= 0 {
		return ActiveHttpCapabilityCatalog{}, serviceError(503, "unavailable: invalid PEP policy revision")
	}
	return buildActiveHTTPCatalogWithPEP(ctx, p, p.providerID, *pep)
}

func (p *PartitionPDP) ActiveHttpCapabilityCatalog(ctx context.Context, provider string) (ActiveHttpCapabilityCatalog, error) {
	if err := p.checkFreshAndProvider(provider); err != nil {
		return ActiveHttpCapabilityCatalog{}, err
	}
	pep, err := p.activeUserPEP(ctx)
	if err != nil {
		return ActiveHttpCapabilityCatalog{}, err
	}
	return p.httpCatalogWithPEP(ctx, provider, pep)
}

func (p *PartitionPDP) grpcCatalogWithPEP(ctx context.Context, provider string, pep ProjectedPEPClient) (ActiveGRPCCatalog, error) {
	cat, caps, now, exp, err := decodeProjectedCatalog[GRPCCapability](ctx, p.learner, "grpc_capability_active", provider, pep)
	if err != nil {
		return ActiveGRPCCatalog{}, err
	}
	return ActiveGRPCCatalog{
		SchemaVersion: 1, ProviderID: provider, PEPClientID: pep.PepClientID,
		AuthorizationMode: pep.AuthorizationMode, PEPPolicyRevision: pep.PolicyRevision,
		Generation: uint64(cat.Generation), CatalogDigest: cat.CatalogDigest,
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: exp.Format(time.RFC3339Nano), Capabilities: caps,
	}, nil
}

func (p *PartitionPDP) verifyTokenAndResolve(ctx context.Context, token, org, provider string, pep ProjectedPEPClient, credSub, credAud string) (ExternalIdentity, string, string, time.Time, time.Time, error) {
	identity, err := p.verifier.Verify(ctx, token)
	if err != nil {
		return ExternalIdentity{}, "", "", time.Time{}, time.Time{}, err
	}
	audience := identity.TokenAudience
	if audience == "" {
		audience = identity.TokenClientID
	}
	if (credSub != "" || credAud != "") && (identity.ExternalUserID != credSub || audience != credAud) {
		return ExternalIdentity{}, "", "", time.Time{}, time.Time{}, serviceError(403, "forbidden: provider credential principal mismatch")
	}
	userID, err := p.resolveLocalUser(ctx, identity, org)
	if err != nil {
		return ExternalIdentity{}, "", "", time.Time{}, time.Time{}, err
	}
	now, expires, err := pepLease(provider, pep, 5*time.Second)
	if err != nil {
		return ExternalIdentity{}, "", "", time.Time{}, time.Time{}, err
	}
	return identity, audience, userID, now, expires, nil
}

func decisionReason(allowed bool) string {
	if allowed {
		return "granted"
	}
	return "no_matching_binding"
}

func (p *PartitionPDP) ActiveGRPCCapabilityCatalog(ctx context.Context, provider string) (ActiveGRPCCatalog, error) {
	if err := p.checkFreshAndProvider(provider); err != nil {
		return ActiveGRPCCatalog{}, err
	}
	pep, err := p.activeUserPEP(ctx)
	if err != nil {
		return ActiveGRPCCatalog{}, err
	}
	return p.grpcCatalogWithPEP(ctx, provider, pep)
}

func (p *PartitionPDP) DecideHttpCapability(ctx context.Context, token, org string, in HttpCapabilityDecisionInput) (HttpCapabilityDecision, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return HttpCapabilityDecision{}, serviceError(401, "unauthorized: missing bearer token")
	}
	if in.WireVersion != 2 {
		return HttpCapabilityDecision{}, serviceError(400, "unsupported HTTP capability wire version")
	}
	if err := p.checkFreshAndProvider(in.ProviderID); err != nil {
		return HttpCapabilityDecision{}, err
	}
	pep, err := p.activeUserPEP(ctx)
	if err != nil {
		return HttpCapabilityDecision{}, err
	}
	if in.PEPClientID != pep.PepClientID || in.PEPPolicyRevision != pep.PolicyRevision {
		return HttpCapabilityDecision{}, serviceError(403, "forbidden: HTTP PEP policy binding mismatch")
	}
	if CredentialDigest(token) != in.ProviderCredentialDigest {
		return HttpCapabilityDecision{}, serviceError(403, "forbidden: provider credential digest mismatch")
	}
	cat, err := p.httpCatalogWithPEP(ctx, in.ProviderID, pep)
	if err != nil {
		return HttpCapabilityDecision{}, err
	}
	if cat.Generation != in.CatalogGeneration || cat.CatalogDigest != in.CatalogDigest {
		return HttpCapabilityDecision{}, serviceError(403, "forbidden: stale HTTP capability catalog")
	}
	var matched *HttpCapability
	for i := range cat.Capabilities {
		c := &cat.Capabilities[i]
		if c.Enabled && c.CapabilityID == in.CapabilityID && c.Version == in.CapabilityVersion {
			matched = c
			break
		}
	}
	if matched == nil {
		return HttpCapabilityDecision{}, serviceError(403, "forbidden: HTTP capability is not active")
	}
	if matched.AccessMode != "authorized" {
		return HttpCapabilityDecision{}, serviceError(403, "forbidden: HTTP capability is not authorized mode")
	}
	if matched.Batch != nil || matched.ResponseAuthorization != nil || matched.RecordScope != nil {
		return HttpCapabilityDecision{}, serviceError(412, "precondition failed: partition PDP does not support batch, response, or record-scope capabilities")
	}
	if matched.ActionID == nil || matched.Resource == nil {
		return HttpCapabilityDecision{}, serviceError(503, "authorized capability action or resource missing")
	}
	if err := validateHTTPRequestEvidence(*matched, in); err != nil {
		return HttpCapabilityDecision{}, err
	}
	identity, audience, userID, now, expires, err := p.verifyTokenAndResolve(ctx, token, org, in.ProviderID, pep, in.ProviderCredential.Subject, in.ProviderCredential.Audience)
	if err != nil {
		return HttpCapabilityDecision{}, err
	}
	allowed, err := p.isActionAllowed(ctx, userID, org, *matched.ActionID, matched.Resource.ResourceType, in.ResourceID)
	if err != nil {
		return HttpCapabilityDecision{}, err
	}
	reason := decisionReason(allowed)
	return HttpCapabilityDecision{
		WireVersion:              in.WireVersion,
		PEPPolicyRevision:        pep.PolicyRevision,
		Allowed:                  allowed,
		Reason:                   reason,
		ProviderID:               in.ProviderID,
		PEPClientID:              in.PEPClientID,
		CatalogGeneration:        in.CatalogGeneration,
		CatalogDigest:            in.CatalogDigest,
		CapabilityID:             in.CapabilityID,
		CapabilityVersion:        in.CapabilityVersion,
		ContractDigest:           in.ContractDigest,
		ActionID:                 *matched.ActionID,
		ResourceType:             in.ResourceType,
		ResourceID:               in.ResourceID,
		Method:                   in.Method,
		CanonicalPath:            in.CanonicalPath,
		CanonicalQueryDigest:     in.CanonicalQueryDigest,
		ForwardedHeaderDigest:    in.ForwardedHeaderDigest,
		BodyDigest:               in.BodyDigest,
		BodyLength:               in.BodyLength,
		ProviderCredentialDigest: in.ProviderCredentialDigest,
		ProviderSubject:          identity.ExternalUserID,
		ProviderAudience:         audience,
		RequestBinding:           in.RequestBinding,
		PrincipalDigest:          ExposurePrincipalDigest(userID, org, ""),
		IssuedAt:                 now.Format(time.RFC3339Nano),
		ExpiresAt:                expires.Format(time.RFC3339Nano),
	}, nil
}

func (p *PartitionPDP) DecideGRPCCapability(ctx context.Context, token, org string, in GRPCCapabilityDecisionInput) (GRPCCapabilityDecision, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return GRPCCapabilityDecision{}, serviceError(401, "unauthorized: missing bearer token")
	}
	if err := exactValue("organizationId", org, 256); err != nil {
		return GRPCCapabilityDecision{}, err
	}
	if err := validateGRPCRequestEvidence(in); err != nil {
		return GRPCCapabilityDecision{}, err
	}
	if err := p.checkFreshAndProvider(in.ProviderID); err != nil {
		return GRPCCapabilityDecision{}, err
	}
	if CredentialDigest(token) != in.ProviderCredentialDigest {
		return GRPCCapabilityDecision{}, serviceError(403, "forbidden: provider credential digest mismatch")
	}
	pep, err := p.activeUserPEP(ctx)
	if err != nil {
		return GRPCCapabilityDecision{}, err
	}
	if pep.PepClientID != in.PEPClientID || pep.PolicyRevision != in.PEPPolicyRevision {
		return GRPCCapabilityDecision{}, serviceError(403, "forbidden: gRPC PEP policy binding mismatch")
	}
	cat, err := p.grpcCatalogWithPEP(ctx, in.ProviderID, pep)
	if err != nil {
		return GRPCCapabilityDecision{}, err
	}
	if cat.Generation != in.CatalogGeneration || cat.CatalogDigest != in.CatalogDigest {
		return GRPCCapabilityDecision{}, serviceError(403, "forbidden: stale gRPC capability catalog")
	}
	var matched *GRPCCapability
	for i := range cat.Capabilities {
		c := &cat.Capabilities[i]
		if c.Enabled && c.CapabilityID == in.CapabilityID && c.Version == in.CapabilityVersion {
			matched = c
			break
		}
	}
	if matched == nil {
		return GRPCCapabilityDecision{}, serviceError(403, "forbidden: gRPC capability is not active")
	}
	if in.ContractDigest != matched.ContractDigest || in.FullMethod != matched.FullMethod ||
		in.DescriptorDigest != matched.DescriptorDigest || in.ResourceType != matched.ResourceType ||
		in.ResourceID != matched.ResourceID || matched.MaxMessageBytes == 0 || in.MessageLength > matched.MaxMessageBytes {
		return GRPCCapabilityDecision{}, serviceError(403, "forbidden: gRPC capability evidence mismatch")
	}
	identity, audience, userID, now, expires, err := p.verifyTokenAndResolve(ctx, token, org, in.ProviderID, pep, in.ProviderCredential.Subject, in.ProviderCredential.Audience)
	if err != nil {
		return GRPCCapabilityDecision{}, err
	}
	allowed, err := p.isActionAllowed(ctx, userID, org, matched.ActionID, matched.ResourceType, matched.ResourceID)
	if err != nil {
		return GRPCCapabilityDecision{}, err
	}
	reason := decisionReason(allowed)
	in.ProviderCredential = GRPCCredentialEvidence{Subject: identity.ExternalUserID, Audience: audience}
	return GRPCCapabilityDecision{
		GRPCCapabilityDecisionInput: in,
		Allowed:                     allowed,
		Reason:                      reason,
		ActionID:                    matched.ActionID,
		OrganizationID:              org,
		PrincipalDigest:             ExposurePrincipalDigest(userID, org, ""),
		IssuedAt:                    now.Format(time.RFC3339Nano),
		ExpiresAt:                   expires.Format(time.RFC3339Nano),
	}, nil
}

func (p *PartitionPDP) UserBatchCheck(ctx context.Context, bearer, org, provider string, checks []ApplicationAuthorizationCheck) (UserBatchCheckResult, error) {
	if len(checks) > 1000 {
		return UserBatchCheckResult{}, serviceError(400, "checks must contain at most 1000 items")
	}
	provider = strings.TrimSpace(provider)
	org = strings.TrimSpace(org)
	if provider == "" || org == "" {
		return UserBatchCheckResult{}, serviceError(400, "provider and organization are required")
	}
	if err := p.checkFreshAndProvider(provider); err != nil {
		return UserBatchCheckResult{}, err
	}
	pep, err := p.activeUserPEP(ctx)
	if err != nil {
		return UserBatchCheckResult{}, err
	}
	identity, err := p.verifier.Verify(ctx, bearer)
	if err != nil {
		return UserBatchCheckResult{}, err
	}
	userID, err := p.resolveLocalUser(ctx, identity, org)
	if err != nil {
		return UserBatchCheckResult{}, err
	}
	results := make([]AuthorizationDecision, len(checks))
	for i, check := range checks {
		if err := ctx.Err(); err != nil {
			return UserBatchCheckResult{}, serviceError(503, "unavailable: request canceled")
		}
		if strings.TrimSpace(check.Resource.ProviderID) != provider {
			return UserBatchCheckResult{}, serviceError(400, "resource provider must match path provider")
		}
		action := strings.TrimSpace(check.Action)
		resourceType := strings.TrimSpace(check.Resource.ResourceType)
		resourceID := strings.TrimSpace(check.Resource.ID)
		if action == "" || resourceType == "" || resourceID == "" {
			return UserBatchCheckResult{}, serviceError(400, "action and resource type and id are required")
		}
		allowed, err := p.isActionAllowed(ctx, userID, org, action, resourceType, resourceID)
		if err != nil {
			return UserBatchCheckResult{}, err
		}
		reason := "no_matching_binding"
		if allowed {
			reason = "granted"
		}
		results[i] = AuthorizationDecision{Allowed: allowed, Reason: reason}
	}
	return UserBatchCheckResult{Results: results, PEPPolicyRevision: pep.PolicyRevision}, nil
}
