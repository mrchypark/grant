package api

import (
	"testing"

	"github.com/mrchypark/grant/internal/grant"
)

// Every business route must have a catalog contract. Adding an internal route
// requires an explicit exclusion instead of silently omitting management APIs.
func TestManagementCatalogCoversRegisteredRoutes(t *testing.T) {
	excluded := map[string]bool{
		"GET /api/v1/admin/delegation-clients":                                            true,
		"POST /api/v1/admin/delegation-clients":                                           true,
		"DELETE /api/v1/admin/delegation-clients/{registrationId}":                        true,
		"POST " + delegatedCheckPath:                                                      true,
		"PUT /api/v1/admin/orgs/{organizationId}/apps/{applicationId}/actions/{actionId}": true,
		"POST /api/v1/admin/bootstrap/owner":                                              true,
		"POST /api/v1/admin/identity-links/goauthy":                                       true,
		"GET /ops/providers/{providerId}/enforcers/{pepClientId}":                         true,
		"GET /ops/providers/{providerId}/enforcers/{pepClientId}/receipts":                true,
		"GET /ops/storage-status":                                                         true,
		"PUT /ops/providers/{providerId}/enforcers/{pepClientId}":                         true,
		"PUT /ops/orgless-bindings/{bindingId}":                                           true,
		"POST /api/v1/authz/check":                                                        true,
		"POST /api/v1/authz/batch-check":                                                  true,
		"POST /api/v1/authz/filter":                                                       true,
		"POST /api/v1/application-authz/check":                                            true,
		"POST /api/v1/application-authz/batch-check":                                      true,
		"POST /api/v1/application-authz/filter":                                           true,
		"GET /api/v2/http-capabilities/catalog/{providerId}":                              true,
		"POST /api/v2/http-capabilities/decide":                                           true,
		"GET " + grpcCatalogPath:                                                          true,
		"POST " + grpcDecisionPath:                                                        true,
		"GET " + grpcActivationPath:                                                       true,
		"POST " + grpcGenerationPath:                                                      true,
		"POST " + grpcActivationPath:                                                      true,
		"POST " + providerUserBatchPath:                                                   true,
		"POST " + providerUserFilterPath:                                                  true,
	}
	catalog := make(map[string]bool)
	for _, route := range grant.ManagementRoutes() {
		key := route.Method + " " + route.Path
		if catalog[key] || excluded[key] {
			t.Errorf("duplicate or internal management route: %s", key)
		}
		catalog[key] = true
	}
	for _, pattern := range New(nil, false).patterns {
		if excluded[pattern] {
			delete(excluded, pattern)
			continue
		}
		if !catalog[pattern] {
			t.Errorf("business API missing from management catalog: %s", pattern)
		}
		delete(catalog, pattern)
	}
	for pattern := range catalog {
		t.Errorf("catalog exposes an unregistered route: %s", pattern)
	}
	for pattern := range excluded {
		t.Errorf("stale internal route exclusion: %s", pattern)
	}
}
