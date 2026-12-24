package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type testJWKS struct {
	server *httptest.Server
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	kid    string
	issuer string
	aud    string
}

func newTestJWKS(t *testing.T, aud string) *testJWKS {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	j := &testJWKS{pub: pub, priv: priv, kid: "test-kid-1", aud: aud}
	j.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": j.kid,
				"x": base64.RawURLEncoding.EncodeToString(j.pub),
			}},
		})
	}))
	j.issuer = j.server.URL
	t.Cleanup(j.server.Close)
	return j
}

func (j *testJWKS) sign(t *testing.T, sub, azp string, exp time.Time) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT","kid":"` + j.kid + `"}`))
	claims := map[string]any{
		"iss": j.issuer,
		"aud": j.aud,
		"sub": sub,
		"exp": exp.Unix(),
	}
	if azp != "" {
		claims["azp"] = azp
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	si := hdr + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(j.priv, []byte(si))
	return si + "." + base64.RawURLEncoding.EncodeToString(sig)
}
