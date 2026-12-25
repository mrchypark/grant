package grant

import (
	"context"
	"github.com/mrchypark/rhiza"
	"time"
)

func (s *Service) recordScopeDecision(ctx context.Context, provider string, cap HttpCapability, principal applicationAuthorizationContext, generation uint64, digest, pepID string) (*HttpRecordScope, error) {
	read := func(ctx context.Context) (*HttpRecordScope, error) {
		catalog, e := s.ActiveHttpCapabilityCatalog(ctx, provider)
		if e != nil {
			return nil, e
		}
		if catalog.Generation != generation || catalog.CatalogDigest != digest || catalog.PepClientID != pepID {
			return nil, serviceError(403, "forbidden: stale HTTP capability catalog")
		}
		return s.authorizedRecordScope(ctx, provider, cap, principal)
	}
	if pinnedReadScope(ctx) != nil {
		return read(ctx)
	}
	if !s.store.hasLocalDB() {
		return nil, serviceError(503, "record scope requires a local fenced authority store")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	fence, e := s.store.dbQuery(ctx, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
	if e != nil {
		return nil, serviceError(503, "record scope quorum fence failed")
	}
	return readAtFence(ctx, s, fence.AppliedSlot, read)
}

// Candidates are resolved in a single bounded reverse-lookup query that
// enforces membership, role, agreement, application scope, and consent.
func (s *Service) authorizedRecordScope(ctx context.Context, provider string, cap HttpCapability, principal applicationAuthorizationContext) (*HttpRecordScope, error) {
	member, e := s.store.HasActiveOrganizationMembershipWithConsistency(ctx, principal.UserID, principal.OrganizationID, ReadStrong)
	if e != nil {
		return nil, e
	}
	if !member {
		return nil, serviceError(403, "forbidden: active organization membership required")
	}
	appID := httpAuthorizationApplication(principal)
	if principal.ApplicationID != "" {
		check := UserActionCheck{UserID: principal.UserID, OrganizationID: principal.OrganizationID, ProviderID: provider, ResourceType: cap.Resource.ResourceType, ResourceID: cap.Resource.ID.Value, ActionID: *cap.ActionID, ApplicationID: appID, Consistency: ReadStrong}
		admission, e := s.store.EvaluateUserActions(ctx, []UserActionCheck{check})
		if e != nil {
			return nil, e
		}
		if len(admission) != 1 || !admission[0].ApplicationAllowed {
			return nil, serviceError(403, "forbidden: application action scope or consent is missing")
		}
	}
	if cs := cap.RecordScope.ContainerScope; cs != nil {
		containerCheck := UserActionCheck{
			UserID: principal.UserID, OrganizationID: principal.OrganizationID, ProviderID: provider,
			ResourceType: cs.ResourceType, ResourceID: cs.ResourceID, ActionID: cs.ActionID,
			ApplicationID: appID, Consistency: ReadStrong,
		}
		decisions, e := s.store.EvaluateUserActions(ctx, []UserActionCheck{containerCheck})
		if e != nil {
			return nil, e
		}
		if len(decisions) == 1 && decisions[0].Allowed {
			return &HttpRecordScope{IDs: []string{}, ContainerAllowed: true}, nil
		}
	}
	res, e := s.store.LookupResources(ctx, LookupResourcesInput{
		UserID:         principal.UserID,
		OrganizationID: principal.OrganizationID,
		ProviderID:     provider,
		ResourceType:   cap.Resource.ResourceType,
		ActionID:       *cap.ActionID,
		ApplicationID:  principal.ApplicationID,
		Limit:          int(cap.RecordScope.MaxIDs),
		Consistency:    ReadStrong,
	})
	if e != nil {
		return nil, e
	}
	if res.NextCursor != "" {
		if cap.RecordScope.ResponseEnvelope != nil {
			return &HttpRecordScope{IDs: []string{}, Overflow: true}, nil
		}
		return nil, serviceError(503, "record scope authorized identifier limit exceeded")
	}
	for _, id := range res.ResourceIDs {
		if id == "" || boundedUTF8(id, 256) != nil {
			return nil, serviceError(503, "record scope has an unsupported resource identifier")
		}
	}
	return &HttpRecordScope{IDs: res.ResourceIDs}, nil
}
