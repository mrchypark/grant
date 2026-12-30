package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/grant/internal/grant"
	"github.com/mrchypark/rhiza/pkg/partition"
)

func TestPartitionLearnerValidateJWTConfig(t *testing.T) {
	cases := []struct {
		name    string
		jwksURL string
		wantErr bool
	}{
		{"non-loopback http rejected", "http://idp.example.com/oidc/jwks.json", true},
		{"userinfo rejected", "https://user:pass@idp.example.com/oidc/jwks.json", true},
		{"fragment rejected", "https://idp.example.com/oidc/jwks.json#frag", true},
		{"loopback http allowed", "http://127.0.0.1:18080/oidc/jwks.json", false},
		{"https allowed", "https://idp.example.com/oidc/jwks.json", false},
	}
	for _, tc := range cases {
		err := grant.ValidateJWTConfig(grant.JWTConfig{
			JWKSURL:  tc.jwksURL,
			Issuer:   "https://idp.example.com",
			Audience: "grant",
		})
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: err=%v wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

func TestPartitionLearnerFeedHandlerAndCatalogHelper(t *testing.T) {
	const (
		partToken = "partition-feed-token-0123456789abcdef"
		appKey    = "test-app-auth-key-0123456789abcdef"
		provider  = "items"
		pepID     = "pep-items"
	)
	cols := []string{
		"partition_id", "entry_key", "entry_kind", "organization_id",
		"subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id",
		"allow", "valid_from", "valid_until", "payload_json",
	}
	scope := partition.Scope{SourceID: "test-cluster/v1", Table: grant.AuthzProjectionTable, Partition: provider}
	feedStore := partition.NewFeedStore(partition.FeedConfig{})
	var mu sync.Mutex
	canonical := `{"capabilities":[]}`
	slot := uint64(10)
	source := func(ctx context.Context) (partition.Snapshot, error) {
		mu.Lock()
		canon := canonical
		curSlot := slot
		mu.Unlock()
		return partition.Snapshot{
			SourceID:  scope.SourceID,
			Partition: provider,
			Table:     grant.AuthzProjectionTable,
			Slot:      curSlot,
			Columns:   cols,
			Rows: [][]any{
				{provider, "provider:" + provider, "provider_status", "", "normalized_v2", "", nil, "", "", "", int64(1), nil, nil, `{"revision":"fixture","name":"Items"}`},
				{provider, "pep:" + pepID, "pep_client", "", "service", pepID, nil, "", "", "", int64(1), nil, nil, `{"pepClientId":"pep-items","authorizationMode":"user","lifecycle":"active","policyRevision":7}`},
				{provider, "http_cap_active:" + provider, "http_capability_active", "", "", "", nil, "", "", "", int64(1), nil, nil, `{"generation":3,"catalogDigest":"sha256:deadbeef","activatedAt":"2026-12-21T00:00:00Z","canonicalJson":` + mustQuote(canon) + `}`},
				{provider, "org:org-1", "org_status", "org-1", "", "", nil, "", "", "", int64(1), nil, nil, nil},
				{provider, "member:org-1:u1", "org_membership", "org-1", "", "u1", nil, "", "", "", int64(1), nil, nil, nil},
				{provider, "grant:direct", "role_binding", "org-1", "user", "u1", "r1", "", "item", "doc-1", int64(1), nil, nil, nil},
				{provider, "ra:1", "role_action", "", "", "", "r1", "items.read", "", "", int64(1), nil, nil, nil},
			},
		}, nil
	}
	resolver := func(r *http.Request) (partition.ResolvedSource, error) {
		if r.Header.Get("Authorization") != "Bearer "+partToken {
			return partition.ResolvedSource{}, &partition.HTTPError{Code: http.StatusUnauthorized}
		}
		return partition.ResolvedSource{Scope: scope, Source: source, Key: partToken}, nil
	}
	srv := newPartitionTestServer(partition.FeedHandler(resolver, feedStore))
	defer srv.Close()

	learner, err := grant.OpenPartitionLearner(grant.PartitionLearnerConfig{
		Endpoint:     srv.URL + "/partition",
		Token:        partToken,
		ProviderID:   provider,
		LongPollWait: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("OpenPartitionLearner: %v", err)
	}
	defer learner.Close()

	if learner.IsFresh(0) || learner.IsFresh(-time.Second) {
		t.Fatal("expected IsFresh to fail closed for non-positive maxStaleness")
	}
	if err := learner.Sync(context.Background()); err != nil {
		t.Fatalf("initial feed Sync: %v", err)
	}
	if !learner.IsFresh(30 * time.Second) {
		t.Fatal("expected learner to be fresh after sync")
	}

	h := newPartitionLearnerMux(provider, learner, 30*time.Second, appKey, pepID)

	// Missing/wrong X-Grant-App-Auth-Key must return 401.
	for _, key := range []string{"", "wrong-key"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v2/http-capabilities/catalog/"+provider, nil)
		if key != "" {
			req.Header.Set("X-Grant-App-Auth-Key", key)
		}
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for key=%q, got %d", key, rec.Code)
		}
	}

	// /healthz and /readyz return 200 when synced and fresh.
	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v2/http-capabilities/catalog/"+provider, nil)
	req.Header.Set("X-Grant-App-Auth-Key", appKey)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 catalog, got %d: %s", rec.Code, rec.Body.String())
	}
	var cat grant.ActiveHttpCapabilityCatalog
	if err := json.Unmarshal(rec.Body.Bytes(), &cat); err != nil {
		t.Fatalf("decode catalog: %v", err)
	}
	if cat.ProviderID != provider || cat.PepClientID != pepID || cat.AuthorizationMode != "user" || cat.PEPPolicyRevision != 7 || cat.Generation != 3 || cat.CatalogDigest != "sha256:deadbeef" || cat.IssuedAt == "" || cat.ExpiresAt == "" {
		t.Fatalf("unexpected catalog envelope: %+v", cat)
	}

	// Regression test: /partition/check must return allowed=true with exact providerId and slot=10.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/partition/check", strings.NewReader(`{"organizationId":"org-1","subjectType":"user","subjectId":"u1","actionId":"items.read","resourceType":"item","resourceId":"doc-1"}`))
	req.Header.Set("X-Grant-App-Auth-Key", appKey)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 check, got %d: %s", rec.Code, rec.Body.String())
	}
	var chk struct {
		ProviderID string `json:"providerId"`
		Allowed    bool   `json:"allowed"`
		Slot       uint64 `json:"slot"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &chk); err != nil {
		t.Fatalf("decode /partition/check: %v", err)
	}
	if !chk.Allowed || chk.ProviderID != provider || chk.Slot != 10 {
		t.Fatalf("unexpected /partition/check response: %+v", chk)
	}

	// Unmatched binding must return allowed=false.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/partition/check", strings.NewReader(`{"organizationId":"org-1","subjectType":"user","subjectId":"u1","actionId":"items.read","resourceType":"item","resourceId":"doc-missing"}`))
	req.Header.Set("X-Grant-App-Auth-Key", appKey)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 deny check, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &chk); err != nil || chk.Allowed || chk.Slot != 10 {
		t.Fatalf("expected allowed=false slot=10, got %s (err=%v)", rec.Body.String(), err)
	}

	// Background RunRefresh wakes up on NotifyHint well below the 5s refresh interval / 3s long-poll wait.
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := learner.RunRefresh(ctx, 5*time.Second); err != nil && ctx.Err() == nil {
			t.Errorf("unexpected RunRefresh exit: %v", err)
		}
	}()
	defer func() {
		cancel()
		wg.Wait()
	}()

	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	mu.Lock()
	canonical = `{}`
	slot = 11
	mu.Unlock()
	feedStore.NotifyHint(scope, 11)

	deadline := time.Now().Add(1 * time.Second)
	for learner.Status().AppliedSlot < 11 {
		if time.Now().After(deadline) {
			t.Fatal("background RunRefresh did not wake up via NotifyHint within 1s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("NotifyHint wakeup took too long: %v", elapsed)
	}

	// Check /partition/status, /partition/sync, unconfigured appAuthKey (503), and bad /partition/check inputs (400).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/partition/status", nil)
	req.Header.Set("X-Grant-App-Auth-Key", appKey)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected /partition/status: code=%d cache=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/partition/sync", nil)
	req.Header.Set("X-Grant-App-Auth-Key", appKey)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected /partition/sync: code=%d body=%s", rec.Code, rec.Body.String())
	}

	for name, body := range map[string]string{
		"invalid_json":        `{not-json`,
		"unknown_field":       `{"unknown":true}`,
		"trailing_data":       `{"organizationId":"org-1"}{}`,
		"invalid_consistency": `{"organizationId":"org-1","subjectType":"user","subjectId":"u1","actionId":"items.read","resourceType":"item","resourceId":"doc-1","consistency":"invalid"}`,
		"linearizable":        `{"organizationId":"org-1","subjectType":"user","subjectId":"u1","actionId":"items.read","resourceType":"item","resourceId":"doc-1","consistency":"linearizable"}`,
	} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/partition/check", strings.NewReader(body))
		req.Header.Set("X-Grant-App-Auth-Key", appKey)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s expected 400, got %d: %s", name, rec.Code, rec.Body.String())
		}
	}

	for _, consistency := range []string{"linearizable", "local&consistency=linearizable"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/api/v2/http-capabilities/catalog/"+provider+"?consistency="+consistency, nil)
		req.Header.Set("X-Grant-App-Auth-Key", appKey)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("catalog accepted %s: %d", consistency, rec.Code)
		}
	}
	unconfigured := newPartitionLearnerMux(provider, learner, 30*time.Second, "", pepID)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/partition/check", strings.NewReader(`{}`))
	unconfigured.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when appAuthKey empty, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v2/http-capabilities/catalog/"+provider, nil)
	req.Header.Set("X-Grant-App-Auth-Key", appKey)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for canonicalJson missing capabilities, got %d: %s", rec.Code, rec.Body.String())
	}
}

func mustQuote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestPartitionLearnerFileBackedDataDir(t *testing.T) {
	const (
		partToken = "partition-file-token-0123456789abcdef"
		provider  = "files-disk"
	)
	cols := []string{
		"partition_id", "entry_key", "entry_kind", "organization_id",
		"subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id",
		"allow", "valid_from", "valid_until", "payload_json",
	}
	scope := partition.Scope{SourceID: "file-cluster/v1", Table: grant.AuthzProjectionTable, Partition: provider}
	feedStore := partition.NewFeedStore(partition.FeedConfig{})
	source := func(ctx context.Context) (partition.Snapshot, error) {
		return partition.Snapshot{
			SourceID:  scope.SourceID,
			Partition: provider,
			Table:     grant.AuthzProjectionTable,
			Slot:      1,
			Columns:   cols,
			Rows: [][]any{
				{provider, "provider:" + provider, "provider_status", "", "normalized_v2", "", nil, "", "", "", int64(1), nil, nil, `{"revision":"fixture","name":"Files"}`},
				{provider, "org:org-1", "org_status", "org-1", "", "", nil, "", "", "", int64(1), nil, nil, nil},
				{provider, "member:org-1:u1", "org_membership", "org-1", "", "u1", nil, "", "", "", int64(1), nil, nil, nil},
				{provider, "grant:direct", "role_binding", "org-1", "user", "u1", "r2", "", "file", "f1", int64(1), nil, nil, nil},
				{provider, "ra:2", "role_action", "", "", "", "r2", "files.read", "", "", int64(1), nil, nil, nil},
			},
		}, nil
	}
	resolver := func(r *http.Request) (partition.ResolvedSource, error) {
		if r.Header.Get("Authorization") != "Bearer "+partToken {
			return partition.ResolvedSource{}, &partition.HTTPError{Code: http.StatusUnauthorized}
		}
		return partition.ResolvedSource{Scope: scope, Source: source, Key: partToken}, nil
	}
	srv := newPartitionTestServer(partition.FeedHandler(resolver, feedStore))
	defer srv.Close()

	// Seed a leftover crash orphan and verify preparePartitionDataDir sweeps it cleanly.
	dataDir := filepath.Join(t.TempDir(), "learner-db")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(dataDir, "partition-view-orphan.db")
	if err := os.WriteFile(orphan, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := grant.PreparePartitionDataDir(dataDir); err != nil {
		t.Fatalf("PreparePartitionDataDir: %v", err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("expected orphan file %s to be removed on startup, err=%v", orphan, err)
	}

	learner, err := grant.OpenPartitionLearner(grant.PartitionLearnerConfig{
		Endpoint:     srv.URL + "/partition",
		Token:        partToken,
		ProviderID:   provider,
		LongPollWait: 200 * time.Millisecond,
		DataDir:      dataDir,
	})
	if err != nil {
		t.Fatalf("OpenPartitionLearner with DataDir: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = learner.Close()
		}
	}()
	if err := learner.Sync(context.Background()); err != nil {
		t.Fatalf("Sync with DataDir: %v", err)
	}
	allowed, slot, err := learner.CheckProjectionPermission(context.Background(), grant.ProjectionCheckRequest{
		OrganizationID: "org-1",
		SubjectType:    "user",
		SubjectID:      "u1",
		ActionID:       "files.read",
		ResourceType:   "file",
		ResourceID:     "f1",
		Consistency:    "local",
	})
	if err != nil || !allowed || slot != 1 {
		t.Fatalf("expected allowed=true slot=1 with file-backed SQLite, got allowed=%v slot=%d err=%v", allowed, slot, err)
	}
	// Verify a real partition-view-*.db* file was created on disk (not :memory: fallback).
	dbFiles, err := filepath.Glob(filepath.Join(dataDir, "partition-view-*.db*"))
	if err != nil || len(dbFiles) == 0 {
		t.Fatalf("expected file-backed partition-view-*.db* in %s while open, got %v (err=%v)", dataDir, dbFiles, err)
	}
	closed = true
	if err := learner.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Verify Close() removes the ephemeral view DB files.
	remaining, err := filepath.Glob(filepath.Join(dataDir, "partition-view-*.db*"))
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected partition-view-*.db* cleaned up after Close, got %v (err=%v)", remaining, err)
	}
}

func TestRunEntrypointValidationRejectsBadConfig(t *testing.T) {
	reset := func() {
		t.Setenv("GRANT_BIND_ADDR", "127.0.0.1:0")
		t.Setenv("GRANT_PARTITION_PROVIDER", "items")
		t.Setenv("GRANT_PARTITION_ENDPOINT", "http://127.0.0.1:8080/partition")
		t.Setenv("GRANT_PARTITION_TOKEN", "0123456789abcdef0123456789abcdef")
		t.Setenv("GRANT_APP_AUTH_KEY", "")
		t.Setenv("GRANT_PDP_GRPC_LISTEN_ADDR", "")
		t.Setenv("GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID", "")
		t.Setenv("GRANT_PARTITION_DATA_DIR", "")
		t.Setenv("GRANT_PARTITION_MAX_STALENESS", "30s")
		t.Setenv("GRANT_PARTITION_REFRESH_INTERVAL", "2s")
		t.Setenv("GRANT_PARTITION_LONG_POLL_WAIT", "5s")
		t.Setenv("GRANT_PARTITION_ALLOW_INSECURE_HTTP", "")
	}
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"empty provider", map[string]string{"GRANT_PARTITION_PROVIDER": ""}, "GRANT_PARTITION_PROVIDER is required"},
		{"grant-management rejected", map[string]string{"GRANT_PARTITION_PROVIDER": "grant-management"}, "does not support grant-management"},
		{"non-loopback http rejected", map[string]string{"GRANT_PARTITION_ENDPOINT": "http://remote.example.com/partition"}, "must use https for non-loopback"},
		{"non-loopback http allowed with opt-in", map[string]string{"GRANT_PARTITION_ENDPOINT": "http://grant-voter.internal:8080/partition", "GRANT_PARTITION_ALLOW_INSECURE_HTTP": "true", "GRANT_PARTITION_TOKEN": "short"}, "at least 32 bytes"},
		{"short token rejected", map[string]string{"GRANT_PARTITION_TOKEN": "short"}, "at least 32 bytes"},
		{"token equals app auth key", map[string]string{"GRANT_APP_AUTH_KEY": "0123456789abcdef0123456789abcdef"}, "must differ from GRANT_APP_AUTH_KEY"},
		{"refresh >= maxStaleness", map[string]string{"GRANT_PARTITION_REFRESH_INTERVAL": "30s", "GRANT_PARTITION_MAX_STALENESS": "30s"}, "less than GRANT_PARTITION_MAX_STALENESS"},
		{"refresh+longPoll >= maxStaleness", map[string]string{"GRANT_PARTITION_REFRESH_INTERVAL": "10s", "GRANT_PARTITION_LONG_POLL_WAIT": "20s", "GRANT_PARTITION_MAX_STALENESS": "30s"}, "GRANT_PARTITION_LONG_POLL_WAIT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reset()
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			err := run(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

// Match the voter HTTP limits so the fixture and learner negotiate the same paging format.
func newPartitionTestServer(handler http.Handler) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := partition.WithLimits(r.Context(), partition.Limits{MaxRows: 70000, MaxBytes: 64 << 20, PageRows: 4096, PageBytes: 16 << 20})
		handler.ServeHTTP(w, r.WithContext(ctx))
	}))
}
