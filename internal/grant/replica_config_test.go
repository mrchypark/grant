package grant

import (
	"testing"
)

func TestConfigFromEnvReplicaMode(t *testing.T) {
	t.Setenv("GRANT_MASTER_KEY", "test-master-key-0123456789abcdef")
	t.Setenv("GRANT_APP_AUTH_KEY", "test-app-auth-key-0123456789abcdef")
	t.Setenv("GRANT_JWT_JWKS_URL", "https://idp.example.com/oidc/jwks.json")
	t.Setenv("GRANT_JWT_ISSUER", "https://idp.example.com")
	t.Setenv("GRANT_JWT_AUDIENCE", "grant")
	t.Setenv("GRANT_RUNTIME_MODE", "replica")
	t.Setenv("GRANT_RHIZA_REPLICA_CONFIG_JSON", `{"members":[{"id":"v1","addr":"127.0.0.1:8100","publicKey":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]}]}`)

	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatalf("expected replica mode config to succeed, got %v", err)
	}
	if cfg.Database.RuntimeMode != "replica" {
		t.Fatalf("expected RuntimeMode=replica, got %q", cfg.Database.RuntimeMode)
	}

	t.Setenv("RHIZA_PEER_TOKEN", "should-be-rejected-on-replica")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected replica mode with RHIZA_PEER_TOKEN to fail")
	}
}
