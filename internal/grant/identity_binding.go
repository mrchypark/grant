package grant

import "context"

// IdentityBindingInput names an existing client managed by the configured IdP.
// It never asks Grant to create a client or issue credentials.
type IdentityBindingInput struct {
	ClientID string `json:"clientId"`
}

func (s *Service) BindApplicationIdentityAdmin(ctx context.Context, org, id string, in IdentityBindingInput) (Application, error) {
	clientID, err := required("clientId", in.ClientID)
	if err != nil {
		return Application{}, err
	}
	a, err := s.store.FindApplicationForOrganizationWithConsistency(ctx, id, org, ReadStrong)
	if err != nil {
		return Application{}, err
	}
	if a == nil {
		return Application{}, serviceError(404, "application not found")
	}
	if !a.Active {
		return Application{}, serviceError(409, "application is inactive")
	}
	if a.ProvisioningStatus == "ready" && ptrValue(a.RauthyClientID) != clientID {
		return Application{}, serviceError(409, "ready application identity cannot be rebound")
	}
	return Application{}, serviceError(409, "configured identity provider does not support client binding verification")
}
