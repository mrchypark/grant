package grant

import (
	"strings"
	"testing"
)

func TestMembershipSourceStartupPolicy(t *testing.T) {
	t.Setenv("GRANT_MASTER_KEY", strings.Repeat("m", 32))
	t.Setenv("GRANT_APP_AUTH_KEY", strings.Repeat("a", 32))
	t.Setenv("GRANT_TRUSTED_GATEWAY_KEY", strings.Repeat("g", 32))
	t.Setenv("GRANT_AUTH_PROVIDER", "gateway")
	for _, key := range []string{"GRANT_MEMBERSHIP_SOURCE_PROVIDER", "GRANT_MEMBERSHIP_SOURCE_ISSUER", "GRANT_MEMBERSHIP_SOURCE_COLLECTION_ID", "GRANT_MEMBERSHIP_SOURCE_SUBJECT_PREFIX"} {
		t.Setenv(key, "")
	}
	cfg, err := ConfigFromEnv()
	if err != nil || cfg.Security.MembershipSource != nil {
		t.Fatal("disabled default", err)
	}
	t.Setenv("GRANT_MEMBERSHIP_SOURCE_SUBJECT_PREFIX", "ordinary:%_:")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("prefix without exact source namespace accepted")
	}
	t.Setenv("GRANT_MEMBERSHIP_SOURCE_ISSUER", "https://members.example.test")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("partial source accepted")
	}
	t.Setenv("GRANT_MEMBERSHIP_SOURCE_PROVIDER", "goauthy")
	cfg, err = ConfigFromEnv()
	if err != nil || cfg.Security.MembershipSource == nil || cfg.Security.MembershipSource.Issuer != "https://members.example.test" || cfg.Auth.Goauthy != nil {
		t.Fatal("target namespace must not enable IdP authentication", cfg.Security.MembershipSource, err)
	}
	t.Setenv("GRANT_MEMBERSHIP_SOURCE_COLLECTION_ID", "separate-realm")
	cfg, err = ConfigFromEnv()
	if err != nil || cfg.Security.MembershipSource.CollectionID != "separate-realm" {
		t.Fatal("exact source collection", err)
	}
	if cfg.Security.MembershipSource.SubjectPrefix != "ordinary:%_:" {
		t.Fatal("subject prefix changed spelling")
	}
	t.Setenv("GRANT_MEMBERSHIP_SOURCE_SUBJECT_PREFIX", strings.Repeat("x", 257))
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("unbounded subject prefix accepted")
	}
	t.Setenv("GRANT_MEMBERSHIP_SOURCE_SUBJECT_PREFIX", "ordinary:%_:")
	t.Setenv("GRANT_TRUSTED_GATEWAY_KEY", "")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("source without independent principal assertion key")
	}
}
