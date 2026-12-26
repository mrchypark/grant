package api

import "github.com/mrchypark/grant/internal/grant"

func (s *Server) partyRoutes() {
	s.route("GET", "/api/v1/admin/parties", "master", true, 200, bodyless(func(r *request) (any, error) {
		return s.service.ListPartiesAdmin(r.Context(), r.consistency)
	}))
	s.route("POST", "/api/v1/admin/parties", "master", true, 201, body(true, func(r *request, v grant.CreatePartyInput) (any, error) {
		return s.service.CreatePartyAdmin(r.Context(), v)
	}))
	s.route("GET", "/api/v1/admin/parties/{partyId}", "master", true, 200, bodyless(func(r *request) (any, error) {
		return s.service.GetPartyAdmin(r.Context(), r.PathValue("partyId"), r.consistency)
	}))
	s.route("PATCH", "/api/v1/admin/parties/{partyId}", "master", true, 200, lifecycleBody([]string{"businessNo", "legalName", "active"}, func(r *request, v grant.PatchPartyInput) (any, error) {
		return s.service.PatchPartyAdmin(r.Context(), r.PathValue("partyId"), v)
	}))
	s.route("GET", "/api/v1/orgs/{organizationId}/party-links", "user", false, 200, func(r *request) (any, error) {
		return s.service.ListOrganizationPartyLinksAuthorized(r.Context(), r.principal.UserID, r.principal.OrganizationID, r.consistency)
	})
	s.route("PUT", "/api/v1/admin/orgs/{organizationId}/party-links/{relationType}", "master", true, 200, body(true, func(r *request, v grant.UpsertOrganizationPartyLinkInput) (any, error) {
		return s.service.UpsertOrganizationPartyLinkAdmin(r.Context(), r.PathValue("organizationId"), r.PathValue("relationType"), v.PartyID)
	}))
	s.route("DELETE", "/api/v1/admin/orgs/{organizationId}/party-links/{relationType}", "master", true, 204, func(r *request) (any, error) {
		return nil, s.service.DeleteOrganizationPartyLinkAdmin(r.Context(), r.PathValue("organizationId"), r.PathValue("relationType"))
	})
}
