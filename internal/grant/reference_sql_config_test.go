package grant

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func referenceCredentialFixture(t *testing.T, data string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sql-credential")
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func clearReferenceSQLConfig(t *testing.T) {
	t.Helper()
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "RHIZA_") || strings.HasPrefix(key, "GRANT_RHIZA_") || key == "GRANT_CLUSTER_MEMBERS" || strings.HasPrefix(key, "GRANT_REFERENCE_SQL_") {
			t.Setenv(key, "")
		}
	}
}
func TestReferenceSQLCredentialIsSeparateAndHasNoAdminFallback(t *testing.T) {
	clearReferenceSQLConfig(t)
	token := strings.Repeat("s", 40)
	path := referenceCredentialFixture(t, token+"\n")
	t.Setenv("GRANT_REFERENCE_SQL_URL", "http://grant-rhiza-sql.test.svc.cluster.local/")
	t.Setenv("GRANT_REFERENCE_SQL_CREDENTIAL_FILE", path)
	cfg, err := referenceSQLConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServiceURL != "http://grant-rhiza-sql.test.svc.cluster.local" || cfg.RequestTimeout != 3*time.Second {
		t.Fatal("unexpected explicit SQL configuration")
	}
	got, err := cfg.loadSQLCredential(SecurityConfig{MasterKey: strings.Repeat("m", 40), AppAuthKey: strings.Repeat("a", 40)})
	if err != nil || got != token {
		t.Fatal("SQL-only credential load failed")
	}
	if _, err = cfg.loadSQLCredential(SecurityConfig{MasterKey: token}); err == nil {
		t.Fatal("Grant master key reused as SQL credential")
	}
	for _, key := range []string{"RHIZA_ADMIN_TOKEN", "RHIZA_PEER_TOKEN", "RHIZA_OBJSTORE_SECRET_KEY", "GRANT_RHIZA_CONFIG_JSON"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, strings.Repeat("x", 40))
			if _, e := referenceSQLConfigFromEnv(); e == nil {
				t.Fatal("administrator/storage credentials accepted by SQL-only configuration")
			}
		})
	}
	t.Setenv("GRANT_REFERENCE_SQL_CREDENTIAL_FILE", "")
	t.Setenv("RHIZA_ADMIN_TOKEN", token)
	if _, err = referenceSQLConfigFromEnv(); err == nil {
		t.Fatal("missing SQL credential fell back to runtime admin")
	}
	if _, err = (referenceSQLConfig{}).loadSQLCredential(SecurityConfig{}); err == nil {
		t.Fatal("loader fell back to admin environment")
	}
}
func TestReferenceSQLConfigRejectsSecretLeakageAndInvalidInput(t *testing.T) {
	for _, input := range []string{"invalid-secret-sample", strings.Repeat("s", 40) + "\r\n", strings.Repeat("s", 40) + "\x00", strings.Repeat("s", 4097)} {
		t.Run("credential", func(t *testing.T) {
			c := referenceSQLConfig{SQLCredentialFile: referenceCredentialFixture(t, input)}
			_, err := c.loadSQLCredential(SecurityConfig{})
			if err == nil || strings.Contains(err.Error(), input) {
				t.Fatal("invalid credential accepted or leaked")
			}
		})
	}
	for _, origin := range []string{"", "http://user:private-value@sql.invalid", "http://sql.invalid/path", "http://sql.invalid?credential=private-value"} {
		t.Run("origin", func(t *testing.T) {
			clearReferenceSQLConfig(t)
			t.Setenv("GRANT_REFERENCE_SQL_URL", origin)
			t.Setenv("GRANT_REFERENCE_SQL_CREDENTIAL_FILE", "/not-opened")
			_, err := referenceSQLConfigFromEnv()
			if err == nil || strings.Contains(err.Error(), "private-value") {
				t.Fatal("invalid origin accepted or credentials leaked")
			}
		})
	}
}

func TestReferenceExplicitModeConfigAndNoManagedFallback(t *testing.T) {
	cleanAppEnvironment(t)
	clearReferenceSQLConfig(t)
	t.Setenv("GRANT_MASTER_KEY", strings.Repeat("m", 40))
	t.Setenv("GRANT_APP_AUTH_KEY", strings.Repeat("a", 40))
	t.Setenv("GRANT_AUTH_PROVIDER", "pocketbase")
	t.Setenv("GRANT_POCKETBASE_BASE_URL", "http://127.0.0.1:1")
	t.Setenv("GRANT_POCKETBASE_APPLICATION_ID", "synthetic-app")
	t.Setenv("GRANT_RUNTIME_MODE", "reference-sql")
	t.Setenv("GRANT_REFERENCE_SQL_URL", "http://127.0.0.1:2")
	t.Setenv("GRANT_REFERENCE_SQL_CREDENTIAL_FILE", referenceCredentialFixture(t, strings.Repeat("s", 40)))
	c, err := ConfigFromEnv()
	if err != nil || c.Database.ReferenceSQL == nil || c.Database.Managed || c.Database.LocalNodeRole != "client" || c.Database.DefaultReadConsistency != ReadStrong {
		t.Fatalf("explicit reference mode did not select stateless strong-only client: %v", err)
	}
	for _, key := range []string{"RHIZA_APP_MODE", "GRANT_RUNTIME_BIND_ADDR", "GRANT_OPERATOR_BIND_ADDR", "GRANT_READ_FENCE_KEY", "RHIZA_ADMIN_TOKEN"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "not-allowed")
			if _, err := ConfigFromEnv(); err == nil {
				t.Fatal("mixed engine/client configuration accepted")
			}
		})
	}
	if err := os.Unsetenv("GRANT_RUNTIME_MODE"); err != nil {
		t.Fatal(err)
	}
	c, err = ConfigFromEnv()
	if err != nil || c.Database.ReferenceSQL != nil || c.Database.RuntimeMode != "embedded" || c.Database.LocalNodeRole != "voter" {
		t.Fatalf("explicit client mode became a global default: %v", err)
	}
}
