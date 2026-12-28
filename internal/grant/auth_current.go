package grant

import (
	"context"
	"fmt"
	"strings"
)

func (s *Service) effectiveConsistency(c ReadConsistency) ReadConsistency {
	if c != "" {
		return c
	}
	return s.cfg.Database.DefaultReadConsistency
}
func (s *Service) localIdentity(ctx context.Context, identity ExternalIdentity, c ReadConsistency) (User, error) {
	c = s.effectiveConsistency(c)
	if pinnedReadScope(ctx) != nil {
		c = ReadLocal
	}
	u, err := s.store.resolveScopedIdentity(ctx, ExternalIdentityMaterialization{Provider: identity.Provider, Issuer: identity.Issuer, CollectionID: identity.CollectionID, ExternalUserID: identity.ExternalUserID}, c)
	if err != nil {
		return User{}, err
	}
	if u == nil {
		return User{}, serviceError(403, fmt.Sprintf("forbidden: no local user identity available for %s:%s", identity.Provider, identity.ExternalUserID))
	}
	return *u, nil
}
func (s *Service) Authenticate(ctx context.Context, token, organization string, c ReadConsistency) (AuthenticatedPrincipal, error) {
	organization = strings.TrimSpace(organization)
	if organization == "" {
		return AuthenticatedPrincipal{}, serviceError(401, "unauthorized: missing x-organization-id header")
	}
	identity, err := s.externalIdentity(ctx, token)
	if err != nil {
		return AuthenticatedPrincipal{}, err
	}
	user, err := s.localIdentity(ctx, identity, c)
	if err != nil {
		return AuthenticatedPrincipal{}, err
	}
	if !user.Active {
		return AuthenticatedPrincipal{}, serviceError(403, fmt.Sprintf("forbidden: user %s is inactive", user.ID))
	}
	ok, err := s.store.HasActiveOrganizationMembershipWithConsistency(ctx, user.ID, organization, s.effectiveConsistency(c))
	if err != nil {
		return AuthenticatedPrincipal{}, err
	}
	if !ok {
		return AuthenticatedPrincipal{}, serviceError(403, fmt.Sprintf("forbidden: user %s is not an active member of organization %s", user.ID, organization))
	}
	return AuthenticatedPrincipal{UserID: user.ID, OrganizationID: organization}, nil
}
func (s *Service) CurrentUser(ctx context.Context, token, organization string, c ReadConsistency) (CurrentUserView, error) {
	c = s.effectiveConsistency(c)
	if pinnedReadScope(ctx) != nil {
		c = ReadLocal
	}
	identity, err := s.externalIdentity(ctx, token)
	if err != nil {
		return CurrentUserView{}, err
	}
	user, err := s.store.resolveScopedIdentity(ctx, ExternalIdentityMaterialization{Provider: identity.Provider, Issuer: identity.Issuer, CollectionID: identity.CollectionID, ExternalUserID: identity.ExternalUserID}, c)
	if err != nil {
		return CurrentUserView{}, err
	}
	if user == nil {
		return CurrentUserView{}, serviceErrorCode(404, "local user is not provisioned", "LOCAL_USER_NOT_PROVISIONED")
	}
	if !user.Active {
		return CurrentUserView{}, serviceError(403, "forbidden: local user is inactive")
	}
	orgs, err := s.store.ListUserOrganizationsWithConsistency(ctx, user.ID, c)
	if err != nil {
		return CurrentUserView{}, err
	}
	var active *string
	organization = strings.TrimSpace(organization)
	if organization != "" {
		for _, org := range orgs {
			if org.ID == organization {
				active = &organization
				break
			}
		}
		if active == nil {
			return CurrentUserView{}, serviceError(403, fmt.Sprintf("forbidden: user %s is not an active member of organization %s", identity.ExternalUserID, organization))
		}
	}
	return CurrentUserView{Provider: identity.Provider, Issuer: identity.Issuer, CollectionID: identity.CollectionID, ExternalUserID: identity.ExternalUserID, User: *user, Organizations: orgs, ActiveOrganizationID: active}, nil
}
func (s *Service) EnsureCurrentUser(ctx context.Context, token string) (EnsuredUserView, error) {
	identity, err := s.externalIdentity(ctx, token)
	if err != nil {
		return EnsuredUserView{}, err
	}
	if existing, err := s.store.resolveScopedIdentity(ctx, ExternalIdentityMaterialization{Provider: identity.Provider, Issuer: identity.Issuer, CollectionID: identity.CollectionID, ExternalUserID: identity.ExternalUserID}, ReadStrong); err != nil {
		return EnsuredUserView{}, serviceError(403, "forbidden: identity ensure failed")
	} else if existing != nil && !existing.Active {
		return EnsuredUserView{}, serviceError(403, "forbidden: local user is inactive")
	}
	identity = s.enrichIdentityFromUserInfo(ctx, token, identity)
	user, err := s.store.EnsureExternalIdentity(ctx, ExternalIdentityMaterialization{Provider: identity.Provider, Issuer: identity.Issuer, CollectionID: identity.CollectionID, ExternalUserID: identity.ExternalUserID, Email: identity.Email, DisplayName: identity.DisplayName, HasProfileName: identity.HasProfileName})
	if err != nil {
		return EnsuredUserView{}, serviceError(403, "forbidden: identity ensure failed")
	}
	if !user.Active {
		return EnsuredUserView{}, serviceError(403, "forbidden: local user is inactive")
	}
	s.notifyAllPartitionsRefresh(ctx)
	return EnsuredUserView{UserID: user.ID}, nil
}
func (s *Service) SetUserActiveAdmin(ctx context.Context, id string, active bool) (User, error) {
	u, err := s.store.SetUserActive(ctx, id, active)
	if err == nil {
		s.notifyAllPartitionsRefresh(ctx)
	}
	return u, err
}
func (s *Service) Readiness(ctx context.Context) (HealthStatus, bool) {
	h := s.store.Health(ctx)
	switch h.DefaultReadConsistency {
	case ReadStrong:
		return h, h.WriteReady
	case ReadLocal:
		return h, h.ReadReady
	case ReadPreferStrong:
		return h, h.ReadReady || h.WriteReady
	default:
		return h, false
	}
}
func (s *Service) Bootstrap(ctx context.Context) error { return s.store.EnsureBootstrapData(ctx) }
