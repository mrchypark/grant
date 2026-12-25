// Package engine exposes Grant's full embedded authorization and storage
// engine backed by Rhiza.
//
// Use this package when embedding a full Grant voter or read-replica directly
// inside a Go application (including RBAC writes, organization/role/binding
// management, reverse lookup, and partition feed serving). For lightweight,
// sidecar-free read-only authorization decisions on a single provider, prefer
// github.com/mrchypark/grant/pkg/pdp.
package engine

import (
	"context"
	"net/http"

	internalgrant "github.com/mrchypark/grant/internal/grant"
)

// Read consistency constants.
const (
	ReadLocal        = internalgrant.ReadLocal
	ReadStrong       = internalgrant.ReadStrong
	ReadPreferStrong = internalgrant.ReadPreferStrong
)

// Domain enum constants.
const (
	RoleBindingSubjectTypeOrganization = internalgrant.RoleBindingSubjectTypeOrganization
	RoleBindingSubjectTypeGroup        = internalgrant.RoleBindingSubjectTypeGroup
	RoleBindingSubjectTypeUser         = internalgrant.RoleBindingSubjectTypeUser

	RoleBindingStateActive   = internalgrant.RoleBindingStateActive
	RoleBindingStateDisabled = internalgrant.RoleBindingStateDisabled

	ActionRiskLevelLow      = internalgrant.ActionRiskLevelLow
	ActionRiskLevelMedium   = internalgrant.ActionRiskLevelMedium
	ActionRiskLevelHigh     = internalgrant.ActionRiskLevelHigh
	ActionRiskLevelCritical = internalgrant.ActionRiskLevelCritical

	MembershipRoleOwner  = internalgrant.MembershipRoleOwner
	MembershipRoleAdmin  = internalgrant.MembershipRoleAdmin
	MembershipRoleMember = internalgrant.MembershipRoleMember

	MembershipStatusActive   = internalgrant.MembershipStatusActive
	MembershipStatusDisabled = internalgrant.MembershipStatusDisabled
)

// Configuration, telemetry, and domain types.
type (
	Config           = internalgrant.Config
	ServerConfig     = internalgrant.ServerConfig
	SecurityConfig   = internalgrant.SecurityConfig
	AuthConfig       = internalgrant.AuthConfig
	JWTConfig        = internalgrant.JWTConfig
	DelegationConfig = internalgrant.DelegationConfig
	DatabaseConfig   = internalgrant.DatabaseConfig
	HealthStatus     = internalgrant.HealthStatus
	StorageStatus    = internalgrant.StorageStatus
	Error            = internalgrant.Error

	// Core RBAC & entity types.
	User                      = internalgrant.User
	Organization              = internalgrant.Organization
	OrganizationMembership    = internalgrant.OrganizationMembership
	Group                     = internalgrant.Group
	ServiceProvider           = internalgrant.ServiceProvider
	Action                    = internalgrant.Action
	Role                      = internalgrant.Role
	RoleBinding               = internalgrant.RoleBinding
	Application               = internalgrant.Application
	CreateRoleInput           = internalgrant.CreateRoleInput
	CreateRoleBindingInput    = internalgrant.CreateRoleBindingInput
	AuthorizationSubject      = internalgrant.AuthorizationSubject
	AuthorizationResource     = internalgrant.AuthorizationResource
	AuthorizationCheck        = internalgrant.AuthorizationCheck
	AuthorizationDecision     = internalgrant.AuthorizationDecision
	ApplicationCheck          = internalgrant.ApplicationAuthorizationCheck
	LookupResourcesResult     = internalgrant.LookupResourcesResult
	UserBatchCheckResult      = internalgrant.UserBatchCheckResult
	UserFilterResult          = internalgrant.UserFilterResult
	UserLookupResourcesResult = internalgrant.UserLookupResourcesResult
	PartitionTokenRegistry    = internalgrant.PartitionTokenRegistry
	ReadConsistency           = internalgrant.ReadConsistency
)

// Engine owns a Grant Store and Service pair with unified lifecycle management.
// All mutations go through curated Engine methods so CQRS authorization
// projections and partition feeds stay consistent.
type Engine struct {
	store   *internalgrant.Store
	service *internalgrant.Service
}

// ConfigFromEnv loads Grant's configuration from environment variables.
func ConfigFromEnv() (Config, error) {
	return internalgrant.ConfigFromEnv()
}

// ManagedModeRequested reports whether Rhiza Operator managed runtime
// environment variables are configured.
func ManagedModeRequested() bool {
	return internalgrant.ManagedModeRequested()
}

// Open opens a Rhiza-backed Grant Store and constructs its Service.
func Open(ctx context.Context, cfg Config) (*Engine, error) {
	store, err := internalgrant.OpenStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &Engine{store: store, service: internalgrant.NewService(cfg, store)}, nil
}

// OpenWithOperator opens a Rhiza-backed Store, starts the operator listener
// via start before waiting for quorum, and constructs the Service.
func OpenWithOperator(ctx context.Context, cfg Config, start func(http.Handler) error) (*Engine, error) {
	store, err := internalgrant.OpenStoreWithOperator(ctx, cfg, start)
	if err != nil {
		return nil, err
	}
	return &Engine{store: store, service: internalgrant.NewService(cfg, store)}, nil
}

// OpenManaged opens a Rhiza Operator managed-runtime Store and Service.
// Call WaitForManagedReady before serving traffic if startup readiness gating is needed.
func OpenManaged(ctx context.Context, cfg Config) (*Engine, error) {
	store, err := internalgrant.OpenManagedStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &Engine{store: store, service: internalgrant.NewService(cfg, store)}, nil
}

// RestoreLocalStorage runs offline local-mode archive recovery via Rhiza.
func RestoreLocalStorage(ctx context.Context, cfg Config) error {
	return internalgrant.RestoreLocalStorage(ctx, cfg)
}

// ErrorStatus extracts the HTTP status code associated with a Grant error.
func ErrorStatus(err error) int {
	return internalgrant.ErrorStatus(err)
}

func (e *Engine) ready() error {
	if e == nil || e.store == nil || e.service == nil {
		return &Error{Status: http.StatusServiceUnavailable, Message: "grant engine is not initialized"}
	}
	return nil
}

// Close cleanly stops background reconcilers/watchers and closes the Store.
func (e *Engine) Close() error {
	if e == nil || e.store == nil {
		return nil
	}
	return e.store.Close()
}

// WaitForManagedReady blocks until a managed-runtime Store reaches readiness
// or ctx is canceled.
func (e *Engine) WaitForManagedReady(ctx context.Context) error {
	if err := e.ready(); err != nil {
		return err
	}
	return e.store.WaitForManagedReady(ctx)
}

// Bootstrap initializes Grant's default catalog, system roles, and bootstrap user.
func (e *Engine) Bootstrap(ctx context.Context) error {
	if err := e.ready(); err != nil {
		return err
	}
	return e.service.Bootstrap(ctx)
}

// Health returns Grant's read/write readiness status.
func (e *Engine) Health(ctx context.Context) HealthStatus {
	if e == nil || e.store == nil {
		return HealthStatus{Status: "unavailable"}
	}
	return e.store.Health(ctx)
}

// StorageStatus returns SQL-free Rhiza storage, replication, and retention telemetry.
func (e *Engine) StorageStatus() StorageStatus {
	if e == nil || e.store == nil {
		return StorageStatus{}
	}
	return e.store.StorageStatus()
}

// CheckAuthorization evaluates a single subject/action/resource authorization tuple.
func (e *Engine) CheckAuthorization(ctx context.Context, subject AuthorizationSubject, action string, resource AuthorizationResource, consistency ReadConsistency) (AuthorizationDecision, error) {
	if err := e.ready(); err != nil {
		return AuthorizationDecision{}, err
	}
	return e.service.CheckAuthorization(ctx, subject, action, resource, consistency)
}

// CheckAuthorizations evaluates a batch of authorization tuples.
func (e *Engine) CheckAuthorizations(ctx context.Context, checks []AuthorizationCheck, consistency ReadConsistency) ([]AuthorizationDecision, error) {
	if err := e.ready(); err != nil {
		return nil, err
	}
	return e.service.CheckAuthorizations(ctx, checks, consistency)
}

// LookupResources performs bounded, cursor-paginated reverse lookup of
// authorized resource IDs.
func (e *Engine) LookupResources(ctx context.Context, subject AuthorizationSubject, providerID, resourceType, actionID string, limit *int, cursor *string, consistency ReadConsistency) (LookupResourcesResult, error) {
	if err := e.ready(); err != nil {
		return LookupResourcesResult{}, err
	}
	return e.service.LookupResources(ctx, subject, providerID, resourceType, actionID, limit, cursor, consistency)
}

// UserBatchCheck evaluates a batch of authorization checks for the authenticated
// user represented by bearer in org/provider.
func (e *Engine) UserBatchCheck(ctx context.Context, bearer, org, provider string, checks []ApplicationCheck) (UserBatchCheckResult, error) {
	if err := e.ready(); err != nil {
		return UserBatchCheckResult{}, err
	}
	return e.service.UserBatchCheck(ctx, bearer, org, provider, checks)
}

// UserFilter filters resources to those authorized for the authenticated user
// represented by bearer in org/provider.
func (e *Engine) UserFilter(ctx context.Context, bearer, org, provider, action string, resources []AuthorizationResource) (UserFilterResult, error) {
	if err := e.ready(); err != nil {
		return UserFilterResult{}, err
	}
	return e.service.UserFilter(ctx, bearer, org, provider, action, resources)
}

// UserLookupResources performs reverse lookup of authorized resource IDs for
// the authenticated user represented by bearer.
func (e *Engine) UserLookupResources(ctx context.Context, bearer, org, provider, resourceType, actionID string, limit *int, cursor *string) (UserLookupResourcesResult, error) {
	if err := e.ready(); err != nil {
		return UserLookupResourcesResult{}, err
	}
	return e.service.UserLookupResources(ctx, bearer, org, provider, resourceType, actionID, limit, cursor)
}

// UpsertServiceProviderAdmin creates or updates a service provider and
// refreshes its partition projection.
func (e *Engine) UpsertServiceProviderAdmin(ctx context.Context, p ServiceProvider) (ServiceProvider, error) {
	if err := e.ready(); err != nil {
		return ServiceProvider{}, err
	}
	return e.service.UpsertServiceProviderAdmin(ctx, p)
}

// CreateProviderAction creates an action under provider.
func (e *Engine) CreateProviderAction(ctx context.Context, provider string, a Action) (Action, error) {
	if err := e.ready(); err != nil {
		return Action{}, err
	}
	return e.service.CreateProviderAction(ctx, provider, a)
}

// ListRolesAuthorized lists system and organization roles visible to user in org.
func (e *Engine) ListRolesAuthorized(ctx context.Context, user, org string, consistency ReadConsistency) ([]Role, error) {
	if err := e.ready(); err != nil {
		return nil, err
	}
	return e.service.ListRolesAuthorized(ctx, user, org, consistency)
}

// CreateRoleAuthorized creates a custom organization role.
func (e *Engine) CreateRoleAuthorized(ctx context.Context, user, org string, in CreateRoleInput) (Role, error) {
	if err := e.ready(); err != nil {
		return Role{}, err
	}
	return e.service.CreateRoleAuthorized(ctx, user, org, in)
}

// ReplaceRoleActionsAuthorized replaces the actions attached to a custom role
// and refreshes affected partition projections.
func (e *Engine) ReplaceRoleActionsAuthorized(ctx context.Context, user, org, roleID string, actionIDs []string) ([]Action, error) {
	if err := e.ready(); err != nil {
		return nil, err
	}
	return e.service.ReplaceRoleActionsAuthorized(ctx, user, org, roleID, actionIDs)
}

// ListRoleBindingsAuthorized lists role bindings for org.
func (e *Engine) ListRoleBindingsAuthorized(ctx context.Context, user, org string, consistency ReadConsistency) ([]RoleBinding, error) {
	if err := e.ready(); err != nil {
		return nil, err
	}
	return e.service.ListRoleBindingsAuthorized(ctx, user, org, consistency)
}

// CreateRoleBindingAuthorized creates a role binding and refreshes the
// affected provider's partition projection.
func (e *Engine) CreateRoleBindingAuthorized(ctx context.Context, user, org string, in CreateRoleBindingInput) (RoleBinding, error) {
	if err := e.ready(); err != nil {
		return RoleBinding{}, err
	}
	return e.service.CreateRoleBindingAuthorized(ctx, user, org, in)
}

// DeleteRoleBindingAuthorized deletes a role binding and refreshes the
// affected provider's partition projection.
func (e *Engine) DeleteRoleBindingAuthorized(ctx context.Context, user, org, bindingID string) error {
	if err := e.ready(); err != nil {
		return err
	}
	return e.service.DeleteRoleBindingAuthorized(ctx, user, org, bindingID)
}

// NewPartitionTokenRegistry creates a hot-reloadable multi-provider /partition
// FeedHandler registry backed by this voter's Rhiza store.
func (e *Engine) NewPartitionTokenRegistry(initial map[string]string) (*PartitionTokenRegistry, error) {
	if err := e.ready(); err != nil {
		return nil, err
	}
	return e.store.NewPartitionTokenRegistry(initial)
}

// ConfigurePartitionFeedCache enables Rhiza's DiskCache on this voter's
// partition FeedStore. Must be called before NewPartitionTokenRegistry.
func (e *Engine) ConfigurePartitionFeedCache(dir string, maxBytes int64) error {
	if err := e.ready(); err != nil {
		return err
	}
	return e.store.ConfigurePartitionFeedCache(dir, maxBytes)
}

// RefreshProviderAuthzProjection rebuilds the CQRS projection for providerID.
func (e *Engine) RefreshProviderAuthzProjection(ctx context.Context, providerID string) (int, error) {
	if err := e.ready(); err != nil {
		return 0, err
	}
	return e.store.RefreshProviderAuthzProjection(ctx, providerID)
}
