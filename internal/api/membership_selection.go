package api

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/mrchypark/grant/internal/grant"
)

const providerMembershipSelectionPath = "/api/v2/providers/{providerId}/authz/membership-selection"

type membershipSelectionRequest struct {
	Action                    string   `json:"action"`
	Resource                  resource `json:"resource"`
	Scope                     string   `json:"scope"`
	SelectedOrganizationID    string   `json:"selectedOrganizationId,omitempty"`
	SubjectIDs                []string `json:"subjectIds" optional:"true"`
	RequireSharedOrganization *bool    `json:"requireSharedOrganization,omitempty"`
}

func (v *membershipSelectionRequest) UnmarshalJSON(data []byte) error {
	type plain membershipSelectionRequest
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if bytes.Equal(bytes.TrimSpace(fields["requireSharedOrganization"]), []byte("null")) {
		return fmt.Errorf("requireSharedOrganization must be a boolean when present")
	}
	return json.Unmarshal(data, (*plain)(v))
}

func (s *Server) membershipSelectionRoutes() {
	s.route("POST", providerMembershipSelectionPath, "http-decision", false, 200, body(true, func(r *request, v membershipSelectionRequest) (any, error) {
		provider := r.PathValue("providerId")
		if !validProviderUserID(provider) {
			return nil, failure(422, "invalid providerId")
		}
		res, err := v.Resource.input()
		if err != nil {
			return nil, err
		}
		return s.service.SelectUserMembershipSubjects(r.Context(), r.org, provider, grant.MembershipSelectionRequest{Check: grant.ApplicationAuthorizationCheck{Action: v.Action, Resource: res}, Scope: v.Scope, SelectedOrganizationID: v.SelectedOrganizationID, SubjectIDs: v.SubjectIDs, RequireSharedOrganization: v.RequireSharedOrganization})
	}))
}
