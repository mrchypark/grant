package grant

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// The issuer and endpoint are operator pins, never derived from a token.
type DelegationConfig struct{ Issuer, Endpoint, ClientID, Secret string }

func loadDelegationConfig(c *Config) error {
	d := DelegationConfig{os.Getenv("GRANT_DELEGATION_ISSUER"), os.Getenv("GRANT_DELEGATION_INTROSPECTION_URL"), os.Getenv("GRANT_DELEGATION_CLIENT_ID"), os.Getenv("GRANT_DELEGATION_CLIENT_SECRET")}
	if d == (DelegationConfig{}) {
		return nil
	}
	for _, raw := range []string{d.Issuer, d.Endpoint} {
		u, e := url.Parse(raw)
		if e != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"))) {
			return fmt.Errorf("invalid delegation issuer or introspection endpoint")
		}
	}
	if strings.TrimSpace(d.ClientID) == "" || strings.TrimSpace(d.Secret) == "" {
		return fmt.Errorf("missing delegation introspection credentials")
	}
	c.Delegation = &d
	return nil
}

type actorEvidence struct {
	client, audience string
	exp              int64
}

// RFC 7662 does not identify the issuance grant. Only register dedicated
// machine clients whose issuer enforces the access-token-only contract.
func (s *Service) delegationActor(ctx context.Context, token string) (actorEvidence, error) {
	var a actorEvidence
	d := s.cfg.Delegation
	if d == nil || !isToken68(token) {
		return a, serviceError(403, "delegation unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, d.Endpoint, strings.NewReader(form.Encode()))
	if e != nil {
		return a, serviceError(503, "invalid introspection configuration")
	}
	req.SetBasicAuth(url.QueryEscape(d.ClientID), url.QueryEscape(d.Secret))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	fields, e := s.introspectionJSON(ctx, req, "delegation")
	if e != nil {
		return a, e
	}
	var active bool
	var iss, kind string
	var aud []string
	if !introspectionField(fields, "aud", &a.audience) && introspectionField(fields, "aud", &aud) && len(aud) == 1 {
		a.audience = aud[0]
	}
	if !introspectionField(fields, "active", &active) || !active || !introspectionField(fields, "client_id", &a.client) || a.client == "" || a.audience == "" || !introspectionField(fields, "exp", &a.exp) || a.exp <= time.Now().Unix() ||
		fields["act"] != nil || fields["cnf"] != nil ||
		(fields["iss"] != nil && (!introspectionField(fields, "iss", &iss) || iss != d.Issuer)) ||
		(fields["token_type"] != nil && (!introspectionField(fields, "token_type", &kind) || !strings.EqualFold(kind, "Bearer"))) {
		return actorEvidence{}, serviceError(401, "invalid delegated service token")
	}
	return a, nil
}
