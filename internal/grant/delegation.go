package grant

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

type DelegationClient struct {
	Issuer         string `json:"issuer"`
	ClientID       string `json:"clientId"`
	OrganizationID string `json:"organizationId"`
	ApplicationID  string `json:"applicationId"`
	ProviderID     string `json:"providerId"`
	Audience       string `json:"audience"`
}
type DelegationClientRecord struct {
	RegistrationID string `json:"registrationId"`
	Issuer         string `json:"issuer"`
	ClientID       string `json:"clientId"`
	OrganizationID string `json:"organizationId"`
	ApplicationID  string `json:"applicationId"`
	ProviderID     string `json:"providerId"`
	Audience       string `json:"audience"`
	Revoked        bool   `json:"revoked"`
}
type TaskDelegationRecord struct {
	DelegationID   string                 `json:"delegationId"`
	RegistrationID string                 `json:"registrationId"`
	UserID         string                 `json:"userId"`
	OrganizationID string                 `json:"organizationId"`
	GrantID        string                 `json:"grantId"`
	Permissions    []DelegationPermission `json:"permissions"`
	ExpiresAt      string                 `json:"expiresAt"`
	Revoked        bool                   `json:"revoked"`
}
type DelegationPermission struct {
	Action   string             `json:"action"`
	Resource DelegationResource `json:"resource"`
}
type DelegationResource struct {
	Provider string `json:"provider"`
	Type     string `json:"type"`
	ID       string `json:"id"`
}

func (s *Service) RegisterDelegationClient(ctx context.Context, c DelegationClient) (string, error) {
	d := s.cfg.Delegation
	if d == nil || c.Issuer != d.Issuer || c.ClientID == d.ClientID || !capabilityToken(c.ClientID) || !capabilityToken(c.Audience) || !capabilityToken(c.ProviderID) {
		return "", serviceError(422, "invalid delegation client")
	}
	id := requestID()
	n, e := s.store.Exec(ctx, `INSERT INTO delegation_clients(id,issuer,client_id,organization_id,application_id,provider_id,audience)
 SELECT ?,?,?,a.organization_id,a.id,p.id,? FROM applications a JOIN service_providers p ON p.id=? AND p.active=1
 WHERE a.id=? AND a.organization_id=? AND a.active=1 AND a.provisioning_status='ready'
 AND a.application_type='confidential' AND a.first_party=0 AND a.consent_policy='explicit'
 ON CONFLICT(issuer,client_id,provider_id) DO NOTHING`, id, c.Issuer, c.ClientID, c.Audience, c.ProviderID, c.ApplicationID, c.OrganizationID)
	if e != nil {
		return "", e
	}
	if n != 1 {
		return "", serviceError(409, "registration unavailable or already used")
	}
	return id, nil
}
func (s *Service) RevokeDelegationClient(ctx context.Context, id string) error {
	_, e := s.store.Exec(ctx, "UPDATE delegation_clients SET revoked=1 WHERE id=?", id)
	return e
}
func (s *Service) ListDelegationClientsAdmin(ctx context.Context, afterID string, limit int) ([]DelegationClientRecord, error) {
	limit = normalizeReceiptLimit(limit)
	query := "SELECT id,issuer,client_id,organization_id,application_id,provider_id,audience,revoked FROM delegation_clients"
	var args []any
	if afterID != "" {
		query += " WHERE id>?"
		args = append(args, afterID)
	}
	query += " ORDER BY id ASC LIMIT ?"
	args = append(args, limit)
	rows, e := s.store.Query(ctx, ReadStrong, query, args...)
	if e != nil {
		return nil, e
	}
	out := make([]DelegationClientRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, DelegationClientRecord{
			RegistrationID: rowString(r, "id"),
			Issuer:         rowString(r, "issuer"),
			ClientID:       rowString(r, "client_id"),
			OrganizationID: rowString(r, "organization_id"),
			ApplicationID:  rowString(r, "application_id"),
			ProviderID:     rowString(r, "provider_id"),
			Audience:       rowString(r, "audience"),
			Revoked:        rowInt(r, "revoked") != 0,
		})
	}
	return out, nil
}
func (s *Service) ListDelegations(ctx context.Context, user, org string, beforeExpiresAt *int64, beforeID string, limit int) ([]TaskDelegationRecord, error) {
	limit = normalizeReceiptLimit(limit)
	query := "SELECT id,registration_id,user_id,organization_id,grant_id,permissions,expires_at,revoked FROM task_delegations WHERE user_id=? AND organization_id=?"
	args := []any{user, org}
	if beforeExpiresAt != nil {
		query += " AND (expires_at,id)<(?,?)"
		args = append(args, *beforeExpiresAt, beforeID)
	}
	query += " ORDER BY expires_at DESC, id DESC LIMIT ?"
	args = append(args, limit)
	rows, e := s.store.Query(ctx, ReadStrong, query, args...)
	if e != nil {
		return nil, e
	}
	out := make([]TaskDelegationRecord, 0, len(rows))
	for _, r := range rows {
		var ps []DelegationPermission
		if err := json.Unmarshal([]byte(rowString(r, "permissions")), &ps); err != nil {
			return nil, serviceError(503, "invalid stored delegation permissions")
		}
		if ps == nil {
			ps = []DelegationPermission{}
		}
		out = append(out, TaskDelegationRecord{
			DelegationID:   rowString(r, "id"),
			RegistrationID: rowString(r, "registration_id"),
			UserID:         rowString(r, "user_id"),
			OrganizationID: rowString(r, "organization_id"),
			GrantID:        rowString(r, "grant_id"),
			Permissions:    ps,
			ExpiresAt:      time.Unix(rowInt(r, "expires_at"), 0).UTC().Format(time.RFC3339),
			Revoked:        rowInt(r, "revoked") != 0,
		})
	}
	return out, nil
}
func (s *Service) RevokeDelegation(ctx context.Context, user, org, id string) error {
	_, e := s.store.Exec(ctx, "UPDATE task_delegations SET revoked=1 WHERE id=? AND user_id=? AND organization_id=?", id, user, org)
	return e
}

// Never evaluate a delegation as an app-less check or a trusted app.
// The original explicit consent ID must still be live at execution.
func (s *Service) delegationAuthority(ctx context.Context, user, org, registration string, ps []DelegationPermission) (string, error) {
	deny := serviceError(403, "delegation not permitted")
	rows, e := s.store.Query(ctx, ReadStrong, `SELECT c.application_id,c.provider_id,g.id AS consent_id
 FROM delegation_clients c JOIN applications a ON a.id=c.application_id AND a.organization_id=c.organization_id
 JOIN application_grants g ON g.application_id=a.id AND g.organization_id=c.organization_id
 JOIN organization_memberships m ON m.organization_id=c.organization_id AND m.user_id=g.user_id
 JOIN organizations o ON o.id=c.organization_id
 WHERE c.id=? AND c.issuer=? AND c.organization_id=? AND c.revoked=0
 AND g.user_id=? AND g.status='active' AND a.application_type='confidential'
 AND a.active=1 AND a.provisioning_status='ready' AND a.first_party=0 AND a.consent_policy='explicit'
 AND m.status='active' AND o.inactivated_at IS NULL`, registration, s.cfg.Delegation.Issuer, org, user)
	if e != nil {
		return "", e
	}
	if len(rows) != 1 {
		return "", deny
	}
	app := rowString(rows[0], "application_id")
	checks := make([]AuthorizationCheck, len(ps))
	for i, p := range ps {
		r := p.Resource
		if r.Provider != rowString(rows[0], "provider_id") || !capabilityToken(p.Action) || !capabilityToken(r.Type) || !capabilityToken(r.ID) {
			return "", deny
		}
		checks[i] = AuthorizationCheck{Subject: AuthorizationSubject{SubjectType: "user", ID: user, OrganizationID: org}, Action: p.Action, Resource: AuthorizationResource{ProviderID: r.Provider, ResourceType: r.Type, ID: r.ID}}
	}
	results, e := s.evaluateAuthorizations(ctx, checks, ReadStrong, &app)
	if e != nil {
		return "", e
	}
	for _, v := range results {
		if !v.Allowed || v.Reason != "explicit_consent" {
			return "", deny
		}
	}
	return rowString(rows[0], "consent_id"), nil
}

func (s *Service) CreateDelegation(ctx context.Context, user, org, registration string, expires time.Time, ps []DelegationPermission) (string, error) {
	if s.cfg.Delegation == nil || expires.Unix() <= time.Now().Unix() || len(ps) == 0 || len(ps) > 1000 {
		return "", serviceError(422, "invalid delegation")
	}
	consent, e := capabilityAuthorizationRead(ctx, s, func(ctx context.Context) (string, error) {
		return s.delegationAuthority(ctx, user, org, registration, ps)
	})
	if e != nil {
		return "", e
	}
	id := requestID()
	data, e := json.Marshal(ps)
	if e != nil {
		return "", e
	}
	n, e := s.store.Exec(ctx, `INSERT INTO task_delegations(id,registration_id,user_id,organization_id,grant_id,permissions,expires_at)
 SELECT ?,c.id,g.user_id,c.organization_id,g.id,?,? FROM delegation_clients c
 JOIN application_grants g ON g.application_id=c.application_id AND g.organization_id=c.organization_id
 WHERE c.id=? AND c.revoked=0 AND g.user_id=? AND c.organization_id=? AND g.id=? AND g.status='active'`, id, string(data), expires.Unix(), registration, user, org, consent)
	if e != nil {
		return "", e
	}
	if n != 1 {
		return "", serviceError(403, "delegation changed")
	}
	return id, nil
}

func (s *Service) CheckDelegation(ctx context.Context, token, org, provider, id string, p DelegationPermission) (AuthorizationDecision, error) {
	deny := AuthorizationDecision{Reason: "delegation_denied"}
	if id == "" || provider == "" || p.Resource.Provider != provider || org == "" {
		return deny, serviceError(422, "invalid delegated check")
	}
	actor, e := s.delegationActor(ctx, token)
	if e != nil {
		return deny, e
	}
	until, e := capabilityAuthorizationRead(ctx, s, func(ctx context.Context) (int64, error) {
		pep, e := s.configuredPEP(ctx, provider)
		if e == nil && (pep.AuthorizationMode != "user" || pep.PolicyRevision <= 0) {
			return 0, serviceError(403, "explicit user PEP required")
		}
		if e != nil {
			return 0, e
		}
		rows, e := s.store.Query(ctx, ReadStrong, `SELECT t.user_id,t.grant_id,t.permissions,t.registration_id,t.expires_at
 FROM task_delegations t JOIN delegation_clients c ON c.id=t.registration_id AND c.organization_id=t.organization_id
 WHERE t.id=? AND t.organization_id=? AND t.revoked=0 AND c.revoked=0 AND c.provider_id=? AND c.issuer=? AND c.client_id=? AND c.audience=?`, id, org, provider, s.cfg.Delegation.Issuer, actor.client, actor.audience)
		if e != nil || len(rows) != 1 {
			return 0, e
		}
		row := rows[0]
		var ps []DelegationPermission
		if json.Unmarshal([]byte(rowString(row, "permissions")), &ps) != nil || !slices.Contains(ps, p) {
			return 0, nil
		}
		consent, e := s.delegationAuthority(ctx, rowString(row, "user_id"), org, rowString(row, "registration_id"), []DelegationPermission{p})
		if e != nil || consent != rowString(row, "grant_id") {
			return 0, e
		}
		if e = requireActivePEP(pep, time.Now()); e != nil {
			return 0, e
		}
		return min(actor.exp, rowInt(row, "expires_at")), nil
	})
	if e != nil {
		if ErrorStatus(e) == 403 {
			return deny, nil
		}
		return deny, e
	}
	if until <= time.Now().Unix() {
		return deny, nil
	}
	return AuthorizationDecision{Allowed: true, Reason: "delegated"}, nil
}
