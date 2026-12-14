package grant

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"
)

// Prepared for the NEW reference-service mode. ConfigFromEnv/OpenStore do not
// enable that mode until the official SDK, SQL-only route credentials and
// guarded batch contract are qualified. No admin/profile/storage credential
// field exists here; server/operator enforce SQL-token identity and lifecycle.
type referenceSQLConfig struct {
	ServiceURL        string
	SQLCredentialFile string
	RequestTimeout    time.Duration
}

func referenceSQLConfigFromEnv() (referenceSQLConfig, error) {
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || value == "" {
			continue
		}
		if strings.HasPrefix(key, "RHIZA_OBJSTORE_") {
			return referenceSQLConfig{}, fmt.Errorf("object-store configuration is not allowed on the reference SQL client")
		}
		switch key {
		case "RHIZA_ADMIN_TOKEN", "RHIZA_PEER_TOKEN", "RHIZA_PEER_TOKENS", "RHIZA_CLUSTER_MEMBERS", "RHIZA_GENERATION_GUARD", "RHIZA_PVC_CONFIG", "GRANT_RHIZA_CONFIG_JSON", "GRANT_RHIZA_REPLICA_CONFIG_JSON", "GRANT_CLUSTER_MEMBERS":
			return referenceSQLConfig{}, fmt.Errorf("engine administrator configuration is not allowed on the reference SQL client")
		}
	}
	c := referenceSQLConfig{ServiceURL: os.Getenv("GRANT_REFERENCE_SQL_URL"), SQLCredentialFile: os.Getenv("GRANT_REFERENCE_SQL_CREDENTIAL_FILE"), RequestTimeout: 3 * time.Second}
	if raw := os.Getenv("GRANT_REFERENCE_SQL_TIMEOUT"); raw != "" {
		var err error
		c.RequestTimeout, err = time.ParseDuration(raw)
		if err != nil {
			return c, fmt.Errorf("invalid reference SQL timeout")
		}
	}
	u, err := url.Parse(c.ServiceURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") || (u.Path != "" && u.Path != "/") {
		return c, fmt.Errorf("reference SQL Service origin is required")
	}
	if c.SQLCredentialFile == "" {
		return c, fmt.Errorf("reference SQL credential file is required")
	}
	if c.RequestTimeout <= 0 || c.RequestTimeout > 30*time.Second {
		return c, fmt.Errorf("reference SQL timeout must be positive and at most 30 seconds")
	}
	c.ServiceURL = strings.TrimSuffix(c.ServiceURL, "/")
	return c, nil
}
func (c referenceSQLConfig) loadSQLCredential(security SecurityConfig) (string, error) {
	if c.SQLCredentialFile == "" {
		return "", fmt.Errorf("reference SQL credential file is required")
	}
	f, err := os.Open(c.SQLCredentialFile)
	if err != nil {
		return "", fmt.Errorf("reference SQL credential file is unavailable")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(data) > 4096 {
		return "", fmt.Errorf("invalid reference SQL credential file")
	}
	token := strings.TrimSuffix(string(data), "\n")
	if len(token) < 32 {
		return "", fmt.Errorf("reference SQL credential is too short")
	}
	for _, b := range []byte(token) {
		if b < 0x21 || b > 0x7e {
			return "", fmt.Errorf("invalid reference SQL credential bytes")
		}
	}
	for _, key := range []string{security.MasterKey, security.AppAuthKey, security.TrustedGatewayKey} {
		if key != "" && token == key {
			return "", fmt.Errorf("reference SQL credential must differ from Grant API credentials")
		}
	}
	return token, nil
}
