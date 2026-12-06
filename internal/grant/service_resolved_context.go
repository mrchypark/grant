package grant

import (
	"context"
	"encoding/json"
	"sort"
	"time"
)

// Match the native resource lookup page budget; overflow never selects a subset.
const resolvedOrganizationLimit = 1000

func (s *Service) resolvedCapabilityDecisionAt(ctx context.Context, token string, r HttpCapabilityDecisionInput, pep ProviderPepClient, cap HttpCapability, identity ExternalIdentity, clock func() time.Time) (HttpCapabilityDecision, error) {
	if readScope(ctx) == nil {
		return HttpCapabilityDecision{}, serviceError(503, "resolved contexts require one existing authorization fence")
	}
	validationTime := clock().UTC()
	var principal applicationAuthorizationContext
	if pep.AuthorizationMode == "user" {
		var err error
		principal, err = s.resolveLocalUserIdentityContext(ctx, identity)
		if err != nil {
			return HttpCapabilityDecision{}, err
		}
	} else {
		user, err := s.localIdentity(ctx, identity, ReadStrong)
		if err != nil {
			return HttpCapabilityDecision{}, err
		}
		if !user.Active {
			return HttpCapabilityDecision{}, serviceError(403, "local user is inactive")
		}
		principal.UserID = user.ID
	}
	rows, err := s.store.Query(ctx, ReadStrong, `SELECT DISTINCT m.organization_id AS id
 FROM organization_memberships m JOIN users u ON u.id=m.user_id
 JOIN organizations o ON o.id=m.organization_id
 WHERE m.user_id=? AND m.status='active' AND u.active=1 AND o.inactivated_at IS NULL
 ORDER BY m.organization_id LIMIT ?`, principal.UserID, resolvedOrganizationLimit+1)
	if err != nil {
		return HttpCapabilityDecision{}, err
	}
	if len(rows) > resolvedOrganizationLimit {
		return HttpCapabilityDecision{}, serviceError(503, "resolved organization context limit exceeded")
	}
	ids := map[string]struct{}{}
	allowed, boundPrincipal := false, pep.AuthorizationMode == "user"
	admittedContext := false
	var expiresAt time.Time
	for _, row := range rows {
		org := rowString(row, "id")
		var candidate applicationAuthorizationContext
		if pep.AuthorizationMode == "user" {
			candidate, err = s.resolveLocalUserAuthorizationContext(ctx, identity, org)
		} else {
			candidate, err = s.resolveLocalApplicationAuthorizationContext(ctx, identity, org)
		}
		if err != nil {
			if ErrorStatus(err) == 403 {
				continue
			}
			return HttpCapabilityDecision{}, err
		}
		_, trusted := ctx.Value(trustedGatewayIdentityKey{}).(ExternalIdentity)
		if (!trusted || token != "") && (candidate.ExternalSubject != r.ProviderCredential.Subject || candidate.ProviderAudience != r.ProviderCredential.Audience) {
			return HttpCapabilityDecision{}, serviceError(403, "provider credential principal mismatch")
		}
		var lease time.Time
		if cap.RecordScope != nil {
			scope, e := s.authorizedRecordScopeAt(ctx, r.ProviderID, cap, candidate, validationTime)
			if e != nil {
				if ErrorStatus(e) == 403 {
					continue
				}
				return HttpCapabilityDecision{}, e
			}
			admittedContext = true
			for _, id := range scope.IDs {
				ids[id] = struct{}{}
			}
			if uint64(len(ids)) > cap.RecordScope.MaxIDs {
				return HttpCapabilityDecision{}, serviceError(503, "resolved scope identifier limit exceeded")
			}
			if len(scope.IDs) != 0 {
				lease = scope.expiresAt
			}
		} else {
			checks := []UserActionCheck{{UserID: candidate.UserID, OrganizationID: org, ApplicationID: httpAuthorizationApplication(candidate), ProviderID: r.ProviderID, ResourceType: r.ResourceType, ResourceID: r.ResourceID, ActionID: *cap.ActionID, Consistency: ReadStrong}}
			decisions, e := s.store.evaluateUserActionsAt(ctx, checks, false, validationTime)
			if e != nil {
				return HttpCapabilityDecision{}, e
			}
			if len(decisions) != 1 {
				return HttpCapabilityDecision{}, serviceError(503, "incomplete resolved authorization decision")
			}
			if decisions[0].Allowed {
				allowed = true
				lease, err = s.actionAgreementExpiry(ctx, r.ProviderID, r.ResourceType, *cap.ActionID, org, validationTime)
				if err != nil {
					return HttpCapabilityDecision{}, err
				}
			}
		}
		if !boundPrincipal {
			principal.ExternalSubject, principal.ProviderAudience, principal.ApplicationID = candidate.ExternalSubject, candidate.ProviderAudience, candidate.ApplicationID
			boundPrincipal = true
		} else if principal.ExternalSubject != candidate.ExternalSubject || principal.ProviderAudience != candidate.ProviderAudience || principal.ApplicationID != candidate.ApplicationID {
			return HttpCapabilityDecision{}, serviceError(403, "ambiguous provider credential principal")
		}
		if !lease.IsZero() && (expiresAt.IsZero() || lease.Before(expiresAt)) {
			expiresAt = lease
		}
	}
	if !boundPrincipal || len(rows) == 0 || cap.RecordScope != nil && !admittedContext {
		return HttpCapabilityDecision{}, serviceError(403, "no eligible active organization context")
	}
	var scope *HttpRecordScope
	if cap.RecordScope != nil {
		scope = &HttpRecordScope{IDs: make([]string, 0, len(ids)), expiresAt: expiresAt}
		for id := range ids {
			scope.IDs = append(scope.IDs, id)
		}
		sort.Strings(scope.IDs)
		canonical, err := canonicalJSON(scope.IDs, "")
		if err != nil {
			return HttpCapabilityDecision{}, err
		}
		scope.Digest = digestBytes([]byte(canonical))
		encoded, err := json.Marshal(scope)
		if err != nil || len(encoded) > 48*1024 {
			return HttpCapabilityDecision{}, serviceError(503, "resolved scope serialized byte limit exceeded")
		}
		allowed = true
	}
	if _, err := s.store.Query(ctx, ReadStrong, "SELECT 1"); err != nil {
		return HttpCapabilityDecision{}, err
	}
	proof := readScope(ctx)
	if ctx.Err() != nil || !proof.pinned || proof.changed || proof.slot < proof.fence {
		return HttpCapabilityDecision{}, serviceError(503, "resolved authorization snapshot expired")
	}
	if err := requireActivePEP(pep, clock()); err != nil {
		return HttpCapabilityDecision{}, err
	}
	if !expiresAt.IsZero() && !clock().Before(expiresAt) {
		return HttpCapabilityDecision{}, serviceError(503, "resolved authorization lease expired")
	}
	return httpCapabilityDecisionResult(r, principal, cap, pep, allowed, "resolved_organization_contexts", scope, expiresAt)
}
