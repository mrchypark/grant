package grant

import (
	"context"
	"time"
)

type AuthenticatedUserActionPolicy struct {
	ProviderID                         string `json:"providerId"`
	ActionID                           string `json:"actionId"`
	ResourceType                       string `json:"resourceType"`
	SelectionMode                      string `json:"selectionMode"`
	State                              string `json:"state"`
	DelegatedAuthorizationCapabilityID string `json:"delegatedAuthorizationCapabilityId,omitempty"`
}

type AuthenticatedUserActionPolicyResult struct {
	AuthenticatedUserActionPolicy
	UpdatedAt string `json:"updatedAt"`
	UpdatedBy string `json:"updatedBy"`
}

func validAuthenticatedUserPolicy(in AuthenticatedUserActionPolicy) bool {
	return capabilityToken(in.ProviderID) && capabilityToken(in.ActionID) && capabilityToken(in.ResourceType) && (in.SelectionMode == "static" || in.SelectionMode == "full") && (in.State == "active" || in.State == "disabled") && (in.DelegatedAuthorizationCapabilityID == "" || in.SelectionMode == "full" && capabilityToken(in.DelegatedAuthorizationCapabilityID))
}

// Only the existing operator/master ingress may call this policy mutation.
func (s *Service) SetAuthenticatedUserActionPolicyAdmin(ctx context.Context, in AuthenticatedUserActionPolicy) (AuthenticatedUserActionPolicyResult, error) {
	if !validAuthenticatedUserPolicy(in) {
		return AuthenticatedUserActionPolicyResult{}, serviceError(422, "invalid authenticated user action policy")
	}
	now, actor := nowString(), ManagementActorFromContext(ctx)
	var statements []Statement
	if in.State == "active" {
		statements = append(statements, assertion(`SELECT 1 FROM actions a JOIN service_providers p ON p.id=a.provider_id AND p.active=1 WHERE a.id=? AND p.id=?`, in.ActionID, in.ProviderID))
	}
	statements = append(statements,
		Statement{SQL: `INSERT INTO authenticated_user_action_policies(provider_id,action_id,resource_type,selection_mode,state,updated_at,updated_by,delegated_authorization_capability_id) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(provider_id,action_id,resource_type,selection_mode) DO UPDATE SET state=excluded.state,updated_at=excluded.updated_at,updated_by=excluded.updated_by,delegated_authorization_capability_id=excluded.delegated_authorization_capability_id`, Args: []any{in.ProviderID, in.ActionID, in.ResourceType, in.SelectionMode, in.State, now, actor, in.DelegatedAuthorizationCapabilityID}},
		Statement{SQL: `UPDATE provider_pep_clients SET policy_revision=policy_revision+1,updated_at=? WHERE provider_id=?`, Args: []any{now, in.ProviderID}},
		Statement{SQL: `INSERT INTO provider_pep_client_receipts(receipt_id,pep_client_id,application_id,provider_id,lifecycle,valid_until,changed_at,changed_by,authorization_mode,policy_revision) SELECT ?||':'||pep_client_id,pep_client_id,application_id,provider_id,lifecycle,valid_until,?,?,authorization_mode,policy_revision FROM provider_pep_clients WHERE provider_id=?`, Args: []any{requestID(), now, actor, in.ProviderID}},
	)
	if err := s.store.Transaction(ctx, statements); err != nil {
		return AuthenticatedUserActionPolicyResult{}, lifecycleError(err)
	}
	return AuthenticatedUserActionPolicyResult{AuthenticatedUserActionPolicy: in, UpdatedAt: now, UpdatedBy: actor}, nil
}

// A baseline is explicit user permission, never an application or membership substitute.
func (s *Service) authenticatedUserActionAllowed(ctx context.Context, principal applicationAuthorizationContext, provider, action, resourceType, mode string) (bool, error) {
	return s.authenticatedUserPolicyAllowed(ctx, principal, provider, action, resourceType, mode, "")
}

func (s *Service) authenticatedUserPolicyAllowed(ctx context.Context, principal applicationAuthorizationContext, provider, action, resourceType, mode, delegatedID string) (bool, error) {
	if principal.UserID == "" || principal.ApplicationID != "" {
		return false, nil
	}
	rows, err := s.store.Query(ctx, ReadStrong, `SELECT 1 FROM authenticated_user_action_policies b JOIN actions a ON a.id=b.action_id AND a.provider_id=b.provider_id JOIN service_providers p ON p.id=a.provider_id AND p.active=1 JOIN users u ON u.id=? AND u.active=1 WHERE b.provider_id=? AND b.action_id=? AND b.resource_type=? AND b.selection_mode=? AND b.state='active' AND (?='' OR b.delegated_authorization_capability_id=?) LIMIT 1`, principal.UserID, provider, action, resourceType, mode, delegatedID, delegatedID)
	return len(rows) == 1, err
}

// Shape only bounds eligibility. The operator attests that this exact backend
// capability delegates authorization queries; HTTP structure cannot prove it.
func delegatedAuthorizationCarrier(cap HttpCapability) bool {
	vars, err := pathVariables(cap.PathTemplate)
	return err == nil && cap.Enabled && capabilityToken(cap.CapabilityID) && cap.AccessMode == "authorized" && cap.Method == "POST" && cap.Resource != nil && cap.Resource.ID.Kind == "constant" && len(vars) == 0 && len(cap.PathParameters) == 0 && cap.Query.Mode == "none" && cap.Request.Authorization == "trusted-identity" && cap.Request.Body == "json" && cap.Request.MaxBytes > 0 && cap.Request.MaxBytes <= 48*1024 && len(cap.Request.ContentTypes) == 1 && cap.Request.ContentTypes[0] == "application/json" && cap.RecordScope == nil && cap.ResponseProjection == nil && cap.ResponseAuthorization == nil && cap.DataConditions == nil && cap.Batch == nil && cap.Request.ScopeBinding == nil
}

// Extractor shape is signed catalog data, not a client-selected baseline mode.
func authenticatedCapabilityMode(cap HttpCapability) string {
	if cap.AccessMode != "authorized" || cap.Method != "GET" || cap.Request.Body != "none" || cap.Request.Authorization != "service-token" || cap.ResponseProjection == nil || cap.Resource == nil || cap.Batch != nil || cap.ResponseAuthorization != nil || cap.RecordScope != nil {
		return ""
	}
	switch cap.Resource.ID.Kind {
	case "pathSegment":
		if cap.ResponseProjection.RecordPointer != nil && cap.ResponseProjection.ListItemsPointer == nil {
			return "static"
		}
	case "constant":
		if cap.ResponseProjection.ListItemsPointer != nil && cap.ResponseProjection.RecordPointer == nil {
			return "full"
		}
	}
	return ""
}

func (s *Service) authenticatedUserCapabilityDecision(ctx context.Context, token, org string, r HttpCapabilityDecisionInput, pep ProviderPepClient, cap HttpCapability, identity ExternalIdentity) (HttpCapabilityDecision, bool, error) {
	mode := authenticatedCapabilityMode(cap)
	delegatedID := ""
	if mode == "" && delegatedAuthorizationCarrier(cap) {
		mode = "full"
		delegatedID = cap.CapabilityID
	}
	if mode == "" || cap.ActionID == nil {
		return HttpCapabilityDecision{}, false, nil
	}
	principal, err := s.resolveLocalUserIdentityContext(ctx, identity)
	if err != nil {
		return HttpCapabilityDecision{}, true, err
	}
	if org != "" {
		principal, err = s.resolveLocalUserAuthorizationContext(ctx, identity, org)
		if err != nil {
			return HttpCapabilityDecision{}, true, err
		}
	}
	_, trusted := ctx.Value(trustedGatewayIdentityKey{}).(ExternalIdentity)
	if (!trusted || token != "") && (principal.ExternalSubject != r.ProviderCredential.Subject || principal.ProviderAudience != r.ProviderCredential.Audience) {
		return HttpCapabilityDecision{}, true, serviceError(403, "provider credential principal mismatch")
	}
	allowed, err := s.authenticatedUserPolicyAllowed(ctx, principal, r.ProviderID, *cap.ActionID, cap.Resource.ResourceType, mode, delegatedID)
	if err != nil || !allowed {
		return HttpCapabilityDecision{}, false, err
	}
	// This is collection admission only for full mode. Native selection still computes row authority.
	if _, err = s.store.Query(ctx, ReadStrong, "SELECT 1"); err != nil {
		return HttpCapabilityDecision{}, true, err
	}
	proof := readScope(ctx)
	if ctx.Err() != nil || proof == nil || !proof.pinned || proof.changed || proof.slot < proof.fence {
		return HttpCapabilityDecision{}, true, serviceError(503, "authenticated user policy read expired")
	}
	if r.ResponseDigest != "" || r.ResponseLength != 0 || r.ResponseReferencesDigest != "" || len(r.ResponseReferences) != 0 {
		return HttpCapabilityDecision{}, true, serviceError(403, "unsupported authenticated user follow-up")
	}
	out, err := httpCapabilityDecisionResult(r, principal, cap, pep, true, "authenticated_user_action_policy", nil, time.Time{})
	return out, true, err
}

func authenticatedPolicySnapshotColumns() []string {
	return []string{"provider_id", "action_id", "resource_type", "selection_mode", "state", "updated_at", "updated_by", "delegated_authorization_capability_id"}
}
