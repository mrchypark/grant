package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/grant/internal/grant"
)

func TestPartitionRebaselineEndpoint(t *testing.T) {
	ctx := context.Background()
	store, err := grant.OpenStore(ctx, grant.Config{
		Database: grant.DatabaseConfig{DataDir: t.TempDir(), DefaultReadConsistency: grant.ReadStrong},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := store.Exec(ctx, "INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('compos','Compos',1,?,?)", now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RefreshProviderAuthzProjection(ctx, "compos"); err != nil {
		t.Fatal(err)
	}
	reg, err := store.NewPartitionTokenRegistry(map[string]string{"compos": strings.Repeat("t", 32)})
	if err != nil {
		t.Fatal(err)
	}
	feed := httptest.NewServer(reg.Handler())
	defer feed.Close()

	learner, err := grant.OpenPartitionLearner(grant.PartitionLearnerConfig{
		Endpoint:     feed.URL + "/partition",
		Token:        strings.Repeat("t", 32),
		ProviderID:   "compos",
		DataDir:      t.TempDir(),
		MaxStaleness: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = learner.Close() }()
	if err := learner.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	mux := newPartitionLearnerMux("compos", learner, 30*time.Second, "app-secret-key", "pep-1")

	// Unauthorized call must return 401.
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/partition/rebaseline", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	// Non-empty body must be rejected with 400.
	badReq := httptest.NewRequest("POST", "/partition/rebaseline", strings.NewReader(`{"extra":true}`))
	badReq.Header.Set("X-Grant-App-Auth-Key", "app-secret-key")
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, badReq)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-empty body, got %d", w.Code)
	}

	// Authorized call must succeed with 200 and increment rebaselines counter.
	req := httptest.NewRequest("POST", "/partition/rebaseline", nil)
	req.Header.Set("X-Grant-App-Auth-Key", "app-secret-key")
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		ProviderID  string `json:"providerId"`
		Rebaselines uint64 `json:"rebaselines"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.ProviderID != "compos" || resp.Rebaselines != 1 {
		t.Fatalf("unexpected rebaseline response: %+v err=%v", resp, err)
	}

	// Validate parseAutoRebaselineEnv combinations.
	for _, tc := range []struct {
		raw     string
		guarded bool
		wantDis bool
		wantErr bool
	}{
		{"", false, false, false},
		{"true", false, false, false},
		{"false", false, true, false},
		{"false", true, true, false},
		{"true", true, false, true},
		{"yes", false, false, true},
	} {
		dis, err := parseAutoRebaselineEnv(tc.raw, tc.guarded)
		if (err != nil) != tc.wantErr || (!tc.wantErr && dis != tc.wantDis) {
			t.Fatalf("parseAutoRebaselineEnv(%q, %v) = (%v, %v), want (%v, err=%v)", tc.raw, tc.guarded, dis, err, tc.wantDis, tc.wantErr)
		}
	}
}
