package grant

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func (s *Service) goauthyJSON(ctx context.Context, req *http.Request, label string) (map[string]json.RawMessage, error) {
	resp, err := s.client.Do(req.WithContext(ctx))
	if err != nil {
		return nil, serviceError(503, "unavailable: "+label+" introspection failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, serviceError(503, "unavailable: "+label+" introspection returned non-200")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(body) > 65536 {
		return nil, serviceError(503, "unavailable: "+label+" response too large")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, serviceError(503, "unavailable: invalid "+label+" response")
	}
	return fields, nil
}

func canonicalGoauthyOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", serviceError(400, "invalid issuer origin")
	}
	return u.Scheme + "://" + u.Host, nil
}

func goauthyField[T any](fields map[string]json.RawMessage, name string, out *T) bool {
	raw, ok := fields[name]
	if !ok || string(raw) == "null" {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}

func (s *Service) externalIdentity(ctx context.Context, authorization string) (ExternalIdentity, error) {
	if strings.TrimSpace(authorization) == "" {
		return ExternalIdentity{}, serviceError(401, "unauthorized: missing bearer token")
	}
	if s.cfg.Auth.Rauthy.JWKSURL == "" {
		return ExternalIdentity{}, serviceError(503, "JWT JWKS endpoint is not configured")
	}
	return s.jwksIdentity(ctx, authorization)
}

func (s *Service) resolveExternalIdentity(ctx context.Context, authorization string, _ ReadConsistency) (ExternalIdentity, error) {
	return s.externalIdentity(ctx, authorization)
}

func rauthyBearer(authorization string) (string, error) {
	raw := strings.TrimSpace(authorization)
	if raw == "" {
		return "", nil
	}
	if len(raw) >= 7 && strings.EqualFold(raw[:7], "Bearer ") {
		token := strings.TrimSpace(raw[7:])
		if token == "" {
			return "", serviceError(401, "unauthorized: empty bearer token")
		}
		return token, nil
	}
	return "", serviceError(401, "unauthorized: bearer token required")
}

func ptrValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func goauthyToken68(token string) bool {
	if token == "" {
		return false
	}
	i := 0
	for i < len(token) {
		c := token[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/' {
			i++
			continue
		}
		break
	}
	if i == 0 {
		return false
	}
	for i < len(token) {
		if token[i] != '=' {
			return false
		}
		i++
	}
	return true
}
