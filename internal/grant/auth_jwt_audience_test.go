package grant

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestJWTAudienceCSVConfig(t *testing.T) {
	t.Setenv("GRANT_MASTER_KEY", "master-key")
	t.Setenv("GRANT_APP_AUTH_KEY", "app-key")
	t.Setenv("GRANT_JWT_JWKS_URL", "http://127.0.0.1:9999/jwks")
	t.Setenv("GRANT_JWT_ISSUER", "https://issuer.example.test")
	const audiences = "grant,reports"
	t.Setenv("GRANT_JWT_AUDIENCE", audiences)
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Auth.JWT.Audience; got != audiences {
		t.Fatalf("JWTConfig.Audience = %q, want %q", got, audiences)
	}
	for _, raw := range []string{"", ",grant", "grant,", "grant,,reports", "grant, \t ,reports"} {
		t.Setenv("GRANT_JWT_AUDIENCE", raw)
		if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "GRANT_JWT_AUDIENCE") {
			t.Errorf("GRANT_JWT_AUDIENCE=%q: want audience configuration error, got %v", raw, err)
		}
	}
}

func TestJWTAudienceCSVExactMatch(t *testing.T) {
	j := newTestJWKS(t, "grant")
	v := NewJWKSVerifier(JWTConfig{Issuer: j.issuer, JWKSURL: j.server.URL, Audience: "grant,reports"}, j.server.Client())
	for _, tc := range []struct {
		name string
		aud  any
		want string
	}{
		{"first", "grant", "grant"},
		{"second", "reports", "reports"},
		{"array", []string{"unrelated", "reports"}, "reports"},
		{"array_first_configured", []string{"grant", "other"}, "grant"},
		{"reverse_claim_order", []string{"reports", "grant"}, "grant"},
		{"null_after_match", []any{"grant", nil}, ""},
		{"empty_before_match", []string{"", "reports"}, ""},
		{"literal_csv", "grant,reports", ""},
		{"prefix", "gran", ""},
		{"suffix", "reports-extra", ""},
		{"case", "Grant", ""},
		{"padded_claim", " reports ", ""},
		{"unmatched_array", []string{"other", "report"}, ""},
		{"empty_array", []string{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := signTestJWT(t, "EdDSA", j.kid, j.priv, map[string]any{
				"iss": j.issuer, "sub": "tester", "azp": "test-client", "aud": tc.aud, "exp": time.Now().Add(time.Minute).Unix(),
			})
			id, err := v.Verify(t.Context(), "Bearer "+token)
			if tc.want == "" {
				if err == nil || ErrorStatus(err) != http.StatusUnauthorized {
					t.Fatalf("aud %v: want unauthorized, got %v", tc.aud, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if id.TokenAudience != tc.want {
				t.Fatalf("TokenAudience = %q, want %q", id.TokenAudience, tc.want)
			}
		})
	}
}

func TestJWTAudienceCSVCacheIsolation(t *testing.T) {
	j := newTestJWKS(t, "reports")
	cfg := JWTConfig{Issuer: j.issuer, JWKSURL: j.server.URL, Audience: "grant, reports", JWKSCacheTTLSeconds: 60}
	v := NewJWKSVerifier(cfg, j.server.Client())
	auth := "Bearer " + j.sign(t, "tester", "test-client", time.Now().Add(time.Minute))
	check := func() {
		t.Helper()
		id, err := v.Verify(t.Context(), auth)
		if err != nil || id.TokenAudience != "reports" {
			t.Fatalf("TokenAudience = %q, err = %v; want reports", id.TokenAudience, err)
		}
	}
	check()
	if len(v.cache.tokens) != 1 {
		t.Fatal("expected a warm verified-token cache")
	}
	// Only the second configured audience changes. A token-cache hit must
	// not bypass the shared JWKS cache's configuration boundary.
	cfg.Audience = "grant, billing"
	if _, err := verifyJWTWithCache(t.Context(), cfg, v.client, &v.cache, auth); err == nil {
		t.Fatal("reused cached identity outside its audience allowlist")
	}
	check()
}

func TestJWTAudienceCSVURLPaths(t *testing.T) {
	const root = "https://grant.example.test"
	const mcp = root + "/mcp"
	j := newTestJWKS(t, root)
	for _, allowed := range []string{root, mcp} {
		v := NewJWKSVerifier(JWTConfig{Issuer: j.issuer, JWKSURL: j.server.URL, Audience: "reports," + allowed}, j.server.Client())
		for _, aud := range []string{root, mcp} {
			j.aud = aud
			auth := "Bearer " + j.sign(t, "tester", "test-client", time.Now().Add(time.Minute))
			id, err := v.Verify(t.Context(), auth)
			if aud == allowed {
				if err != nil || id.TokenAudience != aud {
					t.Errorf("allowed %q: TokenAudience = %q, err = %v", allowed, id.TokenAudience, err)
				}
			} else if err == nil || ErrorStatus(err) != http.StatusUnauthorized {
				t.Errorf("allowed %q, aud %q: want unauthorized, got %v", allowed, aud, err)
			}
		}
	}
}
