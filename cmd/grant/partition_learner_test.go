package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
		"subject_type", "subject_id", "action_id", "resource_type", "resource_id",
		"allow", "valid_from", "valid_until", "payload_json",
	}
	scope := partition.Scope{SourceID: "test-cluster/v1", Table: grant.AuthzProjectionTable, Partition: provider}
	feedStore := partition.NewFeedStore(partition.FeedConfig{})
	canonical := `{"capabilities":[]}`
	slot := uint64(10)
	source := func(ctx context.Context) (partition.Snapshot, error) {
		return partition.Snapshot{
			SourceID:  scope.SourceID,
			Partition: provider,
			Table:     grant.AuthzProjectionTable,
			Slot:      slot,
			Columns:   cols,
			Rows: [][]any{
				{provider, "provider:" + provider, "provider_status", "", "", "", "", "", "", int64(1), nil, nil, `{"name":"Items"}`},
				{provider, "pep:" + pepID, "pep_client", "", "service", pepID, "", "", "", int64(1), nil, nil, `{"pepClientId":"pep-items","authorizationMode":"user","lifecycle":"active","policyRevision":7}`},
				{provider, "http_cap_active:" + provider, "http_capability_active", "", "", "", "", "", "", int64(1), nil, nil, `{"generation":3,"catalogDigest":"sha256:deadbeef","activatedAt":"2026-12-21T00:00:00Z","canonicalJson":` + mustQuote(canonical) + `}`},
			},
		}, nil
	}
	resolver := func(r *http.Request) (partition.ResolvedSource, error) {
		if r.Header.Get("Authorization") != "Bearer "+partToken {
			return partition.ResolvedSource{}, &partition.HTTPError{Code: http.StatusUnauthorized}
		}
		return partition.ResolvedSource{Scope: scope, Source: source, Key: partToken}, nil
	}
	srv := httptest.NewServer(partition.FeedHandler(resolver, feedStore))
	defer srv.Close()

	learner, err := grant.OpenPartitionLearner(grant.PartitionLearnerConfig{
		Endpoint:     srv.URL + "/partition",
		Token:        partToken,
		ProviderID:   provider,
		LongPollWait: 200 * time.Millisecond,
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

	// Empty {} canonicalJson (missing "capabilities") must fail closed with 503.
	canonical = `{}`
	slot = 11
	feedStore.NotifyHint(scope, 11)
	if err := learner.Sync(context.Background()); err != nil {
		t.Fatalf("second feed Sync: %v", err)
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
	b, _ := json.Marshal(s)
	return string(b)
}
