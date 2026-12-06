package grant

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

type MembershipSelectionRequest struct {
	Check                     ApplicationAuthorizationCheck
	Scope                     string
	SelectedOrganizationID    string
	SubjectIDs                []string
	RequireSharedOrganization *bool
}

type MembershipSelectionResult struct {
	MembershipSelection
	PEPPolicyRevision int64  `json:"pepPolicyRevision"`
	IssuedAt          string `json:"issuedAt"`
	ExpiresAt         string `json:"expiresAt"`
}

func (s *Service) SelectUserMembershipSubjects(ctx context.Context, org, provider string, in MembershipSelectionRequest) (MembershipSelectionResult, error) {
	return s.selectUserMembershipSubjectsAt(ctx, org, provider, in, time.Now)
}

func (s *Service) selectUserMembershipSubjectsAt(ctx context.Context, org, provider string, in MembershipSelectionRequest, clock func() time.Time) (MembershipSelectionResult, error) {
	identity, ok := ctx.Value(trustedGatewayIdentityKey{}).(ExternalIdentity)
	if !ok {
		return MembershipSelectionResult{}, serviceError(403, "verified trusted gateway principal required")
	}
	if s.cfg.Security.MembershipSource == nil {
		return MembershipSelectionResult{}, serviceError(503, "membership source is not configured")
	}
	if provider == "" || in.Check.Action == "" || in.Check.Resource.ProviderID != provider || in.Check.Resource.ResourceType == "" || in.Check.Resource.ID == "" || (in.Scope != "static" && in.Scope != "full") {
		return MembershipSelectionResult{}, serviceError(400, "original checked action/resource and explicit static/full scope required")
	}
	source := *s.cfg.Security.MembershipSource
	// Use the same canonical tuple for permission evaluation AND agreement leases.
	in.Check.Action = strings.TrimSpace(in.Check.Action)
	in.Check.Resource.ProviderID = strings.TrimSpace(in.Check.Resource.ProviderID)
	in.Check.Resource.ResourceType = strings.TrimSpace(in.Check.Resource.ResourceType)
	in.Check.Resource.ID = strings.TrimSpace(in.Check.Resource.ID)
	org = strings.TrimSpace(org)
	if in.Check.Action == "" || in.Check.Resource.ResourceType == "" || in.Check.Resource.ID == "" {
		return MembershipSelectionResult{}, serviceError(400, "nonempty original action/resource required")
	}
	ctx = context.WithValue(ctx, replicaIdentityKey{}, identity)
	return capabilityAuthorizationRead(ctx, s, func(ctx context.Context) (MembershipSelectionResult, error) {
		pep, err := s.configuredPEP(ctx, provider)
		if err != nil {
			return MembershipSelectionResult{}, err
		}
		if pep.AuthorizationMode != "user" {
			return MembershipSelectionResult{}, serviceError(403, "explicit current USER PEP policy required")
		}
		if pep.PolicyRevision <= 0 {
			return MembershipSelectionResult{}, serviceError(503, "invalid USER PEP policy revision")
		}
		principal, err := s.resolveLocalUserIdentityContext(ctx, identity)
		if err != nil {
			return MembershipSelectionResult{}, err
		}
		if err = s.validateProviderActions(ctx, provider, []string{in.Check.Action}); err != nil {
			return MembershipSelectionResult{}, err
		}
		validationTime := clock().UTC()
		baseline, err := s.authenticatedUserActionAllowed(ctx, principal, provider, in.Check.Action, in.Check.Resource.ResourceType, in.Scope)
		if err != nil {
			return MembershipSelectionResult{}, err
		}
		organizations := []string{}
		if org != "" {
			if _, err := s.resolveLocalUserAuthorizationContext(ctx, identity, org); err != nil {
				return MembershipSelectionResult{}, err
			}
			organizations = append(organizations, org)
		} else if !baseline || in.Scope == "full" {
			rows, err := s.store.Query(ctx, ReadStrong, `SELECT m.organization_id FROM organization_memberships m JOIN organizations o ON o.id=m.organization_id WHERE m.user_id=? AND m.status='active' AND o.inactivated_at IS NULL ORDER BY m.organization_id LIMIT ?`, principal.UserID, resolvedOrganizationLimit+1)
			if err != nil {
				return MembershipSelectionResult{}, err
			}
			if len(rows) > resolvedOrganizationLimit {
				return MembershipSelectionResult{}, serviceError(503, "membership actor context limit exceeded")
			}
			for _, row := range rows {
				organizations = append(organizations, rowString(row, "organization_id"))
			}
		}
		authority := []string{}
		seen := map[string]bool{}
		var lease time.Time
		staticAllowed := false
		if baseline && in.Scope == "static" {
			authority = append(authority, in.Check.Resource.ID)
			seen[in.Check.Resource.ID] = true
			staticAllowed = true
		}
		if len(organizations) == 0 && !baseline {
			return MembershipSelectionResult{}, serviceError(403, "no organization-independent action permission")
		}
		for _, actorOrg := range organizations {
			principal.OrganizationID = actorOrg
			var ids []string
			var contextLease time.Time
			if in.Scope == "static" {
				if baseline {
					continue
				}
				decisions, err := s.evaluateAuthorizationsAt(ctx, []AuthorizationCheck{{Subject: AuthorizationSubject{SubjectType: "user", ID: principal.UserID, OrganizationID: principal.OrganizationID}, Action: in.Check.Action, Resource: in.Check.Resource}}, ReadStrong, nil, validationTime)
				if err != nil {
					return MembershipSelectionResult{}, err
				}
				if len(decisions) != 1 {
					return MembershipSelectionResult{}, serviceError(503, "incomplete original resource action result")
				}
				if !decisions[0].Allowed {
					continue
				}
				staticAllowed = true
				ids = []string{in.Check.Resource.ID}
				contextLease, err = s.actionAgreementExpiry(ctx, provider, in.Check.Resource.ResourceType, in.Check.Action, actorOrg, validationTime)
				if err != nil {
					return MembershipSelectionResult{}, err
				}
			} else {
				// Existing complete evaluator: no coarse collection grant becomes row authority.
				cap := HttpCapability{ActionID: &in.Check.Action, Resource: &HttpCapabilityResource{ResourceType: in.Check.Resource.ResourceType}, RecordScope: &HttpRecordScopePolicy{Transport: "header-json", MaxIDs: membershipSelectionMaxIDs}}
				scope, err := s.authorizedHeaderRecordScopeAtTime(ctx, provider, cap, principal, validationTime, clock)
				if err != nil {
					return MembershipSelectionResult{}, err
				}
				ids, contextLease = scope.IDs, scope.expiresAt
			}
			for _, id := range ids {
				if !seen[id] {
					seen[id] = true
					authority = append(authority, id)
					if len(authority) > membershipSelectionMaxIDs {
						return MembershipSelectionResult{}, serviceError(503, "membership authority union limit exceeded")
					}
				}
			}
			if len(ids) > 0 && !contextLease.IsZero() && (lease.IsZero() || contextLease.Before(lease)) {
				lease = contextLease
			}
		}
		if in.Scope == "static" && !staticAllowed {
			return MembershipSelectionResult{}, serviceError(403, "original resource action denied")
		}
		sort.Strings(authority)
		encodedAuthority, err := json.Marshal(authority)
		if err != nil || len(encodedAuthority) > membershipSelectionMaxBytes {
			return MembershipSelectionResult{}, serviceError(503, "membership authority byte limit exceeded")
		}
		selection, err := s.store.SelectMembershipSubjects(ctx, MembershipSelectionInput{ActorUserID: principal.UserID, Source: source, AuthorizedSubjectIDs: authority, SelectedOrganizationID: in.SelectedOrganizationID, SubjectIDs: in.SubjectIDs, RequireSharedOrganization: in.RequireSharedOrganization})
		if err != nil {
			return MembershipSelectionResult{}, err
		}
		if _, err = s.store.Query(ctx, ReadStrong, "SELECT 1"); err != nil {
			return MembershipSelectionResult{}, err
		}
		proof := readScope(ctx)
		if ctx.Err() != nil || proof == nil || !proof.pinned || proof.changed || proof.slot < proof.fence {
			return MembershipSelectionResult{}, serviceError(503, "membership selection read proof expired")
		}
		now := clock().UTC()
		expires, err := pepLeaseExpiry(pep, now, 5*time.Second)
		if err != nil {
			return MembershipSelectionResult{}, err
		}
		if !lease.IsZero() && lease.Before(expires) {
			expires = lease
		}
		if !expires.After(now) {
			return MembershipSelectionResult{}, serviceError(503, "membership selection authority expired")
		}
		out := MembershipSelectionResult{MembershipSelection: selection, PEPPolicyRevision: pep.PolicyRevision, IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: expires.Format(time.RFC3339Nano)}
		raw, err := json.Marshal(out)
		if err != nil || len(raw) > membershipSelectionMaxBytes {
			return MembershipSelectionResult{}, serviceError(503, "membership selection result byte limit exceeded")
		}
		return out, nil
	})
}
