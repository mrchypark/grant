package grant

import (
	"context"
	"testing"
	"time"
)

func principalLocalFixtureJWT(t *testing.T) (context.Context, *Service, ExternalIdentity, string, *int) {
	t.Helper()
	ctx, s := serviceFixture(t)
	jwks := newTestJWKS(t, "https://grant.example.test/")
	s.cfg.Auth = AuthConfig{JWT: JWTConfig{JWKSURL: jwks.server.URL, Issuer: jwks.issuer, Audience: jwks.aud}}
	s.client = jwks.server.Client()
	bearer := "Bearer " + jwks.sign(t, "user-sub", "login", time.Now().Add(time.Hour))
	calls := new(int)
	identity, err := s.externalIdentity(ctx, bearer)
	if err != nil {
		t.Fatal(err)
	}
	now := nowString()
	lifecycleExec(t, ctx, s, "INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,last_seen_at,created_at,updated_at) VALUES('principal-id','owner','jwks','','','user-sub',?,?,?)", now, now, now)
	return ctx, s, identity, bearer, calls
}

func TestCapabilityAuthorizationReadFenceFailureDoesNotRead(t *testing.T) {
	for _, role := range []string{"voter", "learner"} {
		t.Run(role, func(t *testing.T) {
			cfg := Config{Database: DatabaseConfig{LocalNodeRole: role}}
			s := NewService(cfg, &Store{cfg: cfg})
			called := false
			result, err := capabilityAuthorizationRead(context.Background(), s, func(context.Context) (bool, error) { called = true; return true, nil })
			if ErrorStatus(err) != 503 || called || result {
				t.Fatalf("result=%v called=%v err=%v", result, called, err)
			}
		})
	}
}
