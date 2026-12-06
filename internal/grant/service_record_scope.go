package grant

import (
	"context"
	"encoding/json"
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
	if readScope(ctx) != nil {
		return read(ctx)
	}
	if s.store.db == nil {
		return nil, serviceError(503, "record scope requires a local fenced authority store")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	fence, e := s.store.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
	if e != nil {
		return nil, serviceError(503, "record scope quorum fence failed")
	}
	return readAtFence(ctx, s, fence.AppliedSlot, read)
}

// Candidates are a bounded superset. The existing evaluator remains the only
// authority for membership, role, agreement, application scope and consent.
func (s *Service) authorizedRecordScope(ctx context.Context, provider string, cap HttpCapability, principal applicationAuthorizationContext) (*HttpRecordScope, error) {
	return s.authorizedRecordScopeAt(ctx, provider, cap, principal, time.Now())
}

func (s *Service) authorizedRecordScopeAt(ctx context.Context, provider string, cap HttpCapability, principal applicationAuthorizationContext, validationTime time.Time) (*HttpRecordScope, error) {
	member, e := s.store.HasActiveOrganizationMembershipWithConsistency(ctx, principal.UserID, principal.OrganizationID, ReadStrong)
	if e != nil {
		return nil, e
	}
	if !member {
		return nil, serviceError(403, "forbidden: active organization membership required")
	}
	check := UserActionCheck{UserID: principal.UserID, OrganizationID: principal.OrganizationID, ProviderID: provider, ResourceType: cap.Resource.ResourceType, ResourceID: cap.Resource.ID.Value, ActionID: *cap.ActionID, ApplicationID: httpAuthorizationApplication(principal), Consistency: ReadStrong}
	admission, e := s.store.evaluateUserActionsAt(ctx, []UserActionCheck{check}, false, validationTime)
	if e != nil {
		return nil, e
	}
	if len(admission) != 1 || (principal.ApplicationID != "" && !admission[0].ApplicationAllowed) {
		return nil, serviceError(403, "forbidden: application action scope or consent is missing")
	}
	maxCandidates := 1000
	if cap.RecordScope.Transport == "header-json" || cap.RecordScope.Transport == "native-query-membership" || cap.RecordScope.Transport == "pep-mutation" {
		maxCandidates = 5000
	}
	rows, e := s.store.Query(ctx, ReadStrong, "SELECT DISTINCT resource_id FROM role_bindings WHERE provider_id=? AND resource_type=? AND subject_organization_id=? AND state='active' ORDER BY resource_id LIMIT ?", provider, cap.Resource.ResourceType, principal.OrganizationID, maxCandidates+1)
	if e != nil {
		return nil, e
	}
	if len(rows) > maxCandidates {
		return nil, serviceError(503, "record scope candidate limit exceeded")
	}
	if cap.RecordScope.Transport == "header-json" || cap.RecordScope.Transport == "native-query-membership" || cap.RecordScope.Transport == "pep-mutation" {
		return s.authorizedHeaderRecordScopeAtTime(ctx, provider, cap, principal, validationTime, time.Now)
	}
	checks := make([]UserActionCheck, 0, len(rows))
	for _, row := range rows {
		id := rowString(row, "resource_id")
		if id == "" || boundedUTF8(id, 256) != nil {
			return nil, serviceError(503, "record scope has an unsupported resource identifier")
		}
		v := check
		v.ResourceID = id
		checks = append(checks, v)
	}
	decisions, e := s.store.evaluateUserActionsAt(ctx, checks, false, validationTime)
	if e != nil {
		return nil, e
	}
	scope := &HttpRecordScope{IDs: []string{}}
	for i, d := range decisions {
		if d.Allowed {
			scope.IDs = append(scope.IDs, checks[i].ResourceID)
			if uint64(len(scope.IDs)) > cap.RecordScope.MaxIDs {
				return nil, serviceError(503, "record scope authorized identifier limit exceeded")
			}
		}
	}
	return scope, nil
}

// Internal pages share the caller's pinned read; no partial scope escapes.
func (s *Service) authorizedHeaderRecordScope(ctx context.Context, provider string, cap HttpCapability, principal applicationAuthorizationContext) (*HttpRecordScope, error) {
	return s.authorizedHeaderRecordScopeAt(ctx, provider, cap, principal, time.Now)
}

func (s *Service) authorizedHeaderRecordScopeAt(ctx context.Context, provider string, cap HttpCapability, principal applicationAuthorizationContext, clock func() time.Time) (*HttpRecordScope, error) {
	return s.authorizedHeaderRecordScopeAtTime(ctx, provider, cap, principal, clock().UTC(), clock)
}

func (s *Service) authorizedHeaderRecordScopeAtTime(ctx context.Context, provider string, cap HttpCapability, principal applicationAuthorizationContext, validationTime time.Time, clock func() time.Time) (*HttpRecordScope, error) {
	in := LookupResourcesInput{UserID: principal.UserID, OrganizationID: principal.OrganizationID, ProviderID: provider, ResourceType: cap.Resource.ResourceType, ActionID: *cap.ActionID, ApplicationID: principal.ApplicationID, Limit: 1000, Consistency: ReadStrong, ValidationTime: validationTime.UTC()}
	scope := &HttpRecordScope{IDs: []string{}}
	// Conservatively cap the lease by any active same-action binding in this org.
	expiresAt, err := s.actionAgreementExpiry(ctx, provider, cap.Resource.ResourceType, *cap.ActionID, principal.OrganizationID, validationTime)
	if err != nil {
		return nil, err
	}
	scope.expiresAt = expiresAt
	for {
		page, err := s.store.LookupResources(ctx, in)
		if err != nil {
			return nil, err
		}
		if !scope.expiresAt.IsZero() && !clock().Before(scope.expiresAt) {
			return nil, serviceError(503, "record scope agreement expired during enumeration")
		}
		for _, id := range page.ResourceIDs {
			if id == "" || boundedUTF8(id, 256) != nil || (len(scope.IDs) > 0 && id <= scope.IDs[len(scope.IDs)-1]) {
				return nil, serviceError(503, "record scope has an unsupported or unordered identifier")
			}
			if (cap.RecordScope.Transport == "native-query-membership" || cap.RecordScope.Transport == "pep-mutation") && !nativeMembershipToken(id, cap.RecordScope.TokenLength) {
				return nil, serviceError(503, "record scope identifier violates native membership token domain")
			}
			scope.IDs = append(scope.IDs, id)
		}
		if uint64(len(scope.IDs)) > cap.RecordScope.MaxIDs {
			return nil, serviceError(503, "record scope authorized identifier limit exceeded")
		}
		if page.NextCursor == "" {
			break
		}
		if page.NextCursor <= in.Cursor || len(scope.IDs) >= 5000 {
			return nil, serviceError(503, "record scope page limit exceeded")
		}
		in.Cursor = page.NextCursor
	}
	canonical, err := canonicalJSON(scope.IDs, "")
	if err != nil {
		return nil, serviceError(503, "record scope digest failed")
	}
	scope.Digest = digestBytes([]byte(canonical))
	encoded, err := json.Marshal(scope)
	if err != nil || len(encoded) > 48*1024 {
		return nil, serviceError(503, "record scope serialized byte limit exceeded")
	}
	return scope, nil
}

func (s *Service) actionAgreementExpiry(ctx context.Context, provider, resourceType, action, org string, validationTime time.Time) (time.Time, error) {
	bounds, err := s.store.Query(ctx, ReadStrong, "WITH "+agreementBoundsSQL+` SELECT MIN(a.ends_at) AS expires_at
 FROM role_bindings b JOIN role_actions ra ON ra.role_id=b.role_id
 JOIN valid_agreements a ON a.id=b.agreement_id
 WHERE b.provider_id=? AND b.resource_type=? AND b.subject_organization_id=?
 AND b.state='active' AND ra.action_id=? AND a.ends_at IS NOT NULL
 AND (a.starts_at IS NULL OR a.starts_at<=?) AND a.ends_at>=?`, provider, resourceType, org, action, validationTime.UTC().Format(agreementTimeLayout), validationTime.UTC().Format(agreementTimeLayout))
	if err != nil || len(bounds) != 1 {
		return time.Time{}, serviceError(503, "record scope agreement lease unavailable")
	}
	bound, ok := bounds[0]["expires_at"]
	if !ok {
		return time.Time{}, serviceError(503, "record scope agreement lease unavailable")
	}
	if bound == nil {
		return time.Time{}, nil
	}
	var expiry time.Time
	switch value := bound.(type) {
	case string:
		expiry, err = time.Parse(agreementTimeLayout, value)
	case time.Time:
		expiry = value.UTC()
	default:
		return time.Time{}, serviceError(503, "record scope agreement lease invalid")
	}
	if err != nil || expiry.IsZero() {
		return time.Time{}, serviceError(503, "record scope agreement lease invalid")
	}
	return expiry, nil
}
