package api

import (
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/grant/internal/grant"
)

const delegatedCheckPath = "/api/v2/providers/{providerId}/authz/delegated-check"

type taskRequest struct {
	RegistrationID string                       `json:"registrationId"`
	ExpiresAt      string                       `json:"expiresAt"`
	Permissions    []grant.DelegationPermission `json:"permissions"`
}
type delegatedRequest struct {
	DelegationID string                   `json:"delegationId"`
	Action       string                   `json:"action"`
	Resource     grant.DelegationResource `json:"resource"`
}

func (s *Server) delegationRoutes() {
	const clients = "/api/v1/admin/delegation-clients"
	const tasks = "/api/v1/orgs/{organizationId}/delegations"
	s.route("GET", clients, "master", true, 200, func(r *request) (any, error) {
		limit, err := parseReceiptLimit(r)
		if err != nil {
			return nil, err
		}
		afterID, err := parseOptionalSingleTextQuery(r, "afterId", 128)
		if err != nil {
			return nil, err
		}
		return s.service.ListDelegationClientsAdmin(r.Context(), afterID, limit)
	})
	s.route("POST", clients, "master", true, 201, body(true, func(r *request, v grant.DelegationClient) (any, error) {
		id, e := s.service.RegisterDelegationClient(r.Context(), v)
		return map[string]string{"registrationId": id}, e
	}))
	s.route("DELETE", clients+"/{registrationId}", "master", true, 204, bodyless(func(r *request) (any, error) {
		return nil, s.service.RevokeDelegationClient(r.Context(), r.PathValue("registrationId"))
	}))
	s.route("GET", tasks, "user", true, 200, func(r *request) (any, error) {
		limit, err := parseReceiptLimit(r)
		if err != nil {
			return nil, err
		}
		beforeExp, beforeID, err := parseDelegationCursor(r)
		if err != nil {
			return nil, err
		}
		return s.service.ListDelegations(r.Context(), r.principal.UserID, r.principal.OrganizationID, beforeExp, beforeID, limit)
	})
	s.route("POST", tasks, "user", true, 201, body(true, func(r *request, v taskRequest) (any, error) {
		if r.bearer == "" {
			return nil, failure(401, "original user bearer required")
		}
		expiry, e := time.Parse(time.RFC3339, v.ExpiresAt)
		if e != nil {
			return nil, failure(422, "invalid expiresAt")
		}
		id, e := s.service.CreateDelegation(r.Context(), r.principal.UserID, r.org, v.RegistrationID, expiry, v.Permissions)
		return map[string]string{"delegationId": id}, e
	}))
	s.route("DELETE", tasks+"/{delegationId}", "user", true, 204, bodyless(func(r *request) (any, error) {
		return nil, s.service.RevokeDelegation(r.Context(), r.principal.UserID, r.org, r.PathValue("delegationId"))
	}))
	s.route("POST", delegatedCheckPath, "app", false, 200, body(true, func(r *request, v delegatedRequest) (any, error) {
		org, e := header(r.Request, "X-Organization-ID", true)
		if e != nil {
			return nil, e
		}
		bearer, e := bearerToken(r.Request)
		if e != nil {
			return nil, e
		}
		if bearer == "" {
			return nil, failure(401, "service bearer required")
		}
		return s.service.CheckDelegation(r.Context(), bearer[len("Bearer "):], org, r.PathValue("providerId"), v.DelegationID, grant.DelegationPermission{Action: v.Action, Resource: v.Resource})
	}))
}

func parseOptionalSingleTextQuery(r *request, name string, maxBytes int) (string, error) {
	vals, ok := r.URL.Query()[name]
	if !ok {
		return "", nil
	}
	if len(vals) != 1 {
		return "", failure(400, name+" must not be repeated")
	}
	v := strings.TrimSpace(vals[0])
	if v == "" || len(v) > maxBytes {
		return "", failure(400, name+" must be a non-empty string")
	}
	return v, nil
}

func parseDelegationCursor(r *request) (*int64, string, error) {
	raw, err := parseOptionalSingleTextQuery(r, "cursor", 256)
	if err != nil || raw == "" {
		return nil, "", err
	}
	expStr, id, ok := strings.Cut(raw, ":")
	if !ok || id == "" {
		return nil, "", failure(400, "cursor must have format <expiresAtUnix>:<delegationId>")
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || exp < 0 {
		return nil, "", failure(400, "cursor must have format <expiresAtUnix>:<delegationId>")
	}
	return &exp, id, nil
}
