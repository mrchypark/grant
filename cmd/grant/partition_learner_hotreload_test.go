package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPartitionProvidersFromEnvFileAndConflicts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "partition-tokens.json")
	raw := []byte(`{"alpha":"alpha-token-0123456789abcdef01234567"}`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRANT_PARTITION_PROVIDERS_FILE", path)
	t.Setenv("GRANT_PARTITION_PROVIDERS_JSON", "")
	t.Setenv("GRANT_PARTITION_PROVIDER", "")
	t.Setenv("GRANT_PARTITION_TOKEN", "")

	got, gotPath, gotHash, err := loadPartitionProvidersFromEnv()
	if err != nil {
		t.Fatalf("loadPartitionProvidersFromEnv: %v", err)
	}
	if gotPath != path || gotHash != sha256.Sum256(raw) || len(got) != 1 || got["alpha"] == "" {
		t.Fatalf("unexpected load result: path=%q len=%d", gotPath, len(got))
	}

	// Combining FILE with JSON must fail.
	t.Setenv("GRANT_PARTITION_PROVIDERS_JSON", `{"beta":"beta-token-0123456789abcdef012345678"}`)
	if _, _, _, err := loadPartitionProvidersFromEnv(); err == nil {
		t.Fatal("expected error combining GRANT_PARTITION_PROVIDERS_FILE and GRANT_PARTITION_PROVIDERS_JSON")
	}

	// Combining FILE with single provider env vars must fail.
	t.Setenv("GRANT_PARTITION_PROVIDERS_JSON", "")
	t.Setenv("GRANT_PARTITION_PROVIDER", "beta")
	if _, _, _, err := loadPartitionProvidersFromEnv(); err == nil {
		t.Fatal("expected error combining GRANT_PARTITION_PROVIDERS_FILE and GRANT_PARTITION_PROVIDER")
	}
}

func TestParsePartitionProvidersJSONRejectsEmptyAndInvalid(t *testing.T) {
	if _, err := parsePartitionProvidersJSON([]byte(`{}`)); err == nil {
		t.Fatal("expected empty JSON object to fail")
	}
	if _, err := parsePartitionProvidersJSON([]byte(`{not-json`)); err == nil {
		t.Fatal("expected invalid JSON to fail")
	}
	got, err := parsePartitionProvidersJSON([]byte(`{"a":"tok-a","b":"tok-b"}`))
	if err != nil || len(got) != 2 {
		t.Fatalf("expected 2 entries, got %v (err=%v)", got, err)
	}
}
