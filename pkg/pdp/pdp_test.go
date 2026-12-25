package pdp_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/grant/pkg/pdp"
	partition "github.com/mrchypark/rhiza/pkg/partitionclient"
)

func newTestJWKS(t *testing.T) (*httptest.Server, func(sub string, exp time.Time) string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": "k1",
				"x": base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
	t.Cleanup(srv.Close)

	sign := func(sub string, exp time.Time) string {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT","kid":"k1"}`))
		payload, _ := json.Marshal(map[string]any{
			"iss": srv.URL,
			"aud": "grant-test",
			"sub": sub,
			"azp": "client-1",
			"exp": exp.Unix(),
		})
		si := hdr + "." + base64.RawURLEncoding.EncodeToString(payload)
		sig := ed25519.Sign(priv, []byte(si))
		return "Bearer " + si + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	return srv, sign
}

func TestInProcessPDPEndToEndAndRevocation(t *testing.T) {
	const token = "pkg-pdp-e2e-partition-token-0123456789"
	jwksSrv, signJWT := newTestJWKS(t)

	var revoked atomic.Bool
	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "action_id", "resource_type", "resource_id", "allow", "valid_from", "valid_until", "payload_json"}
	source := func(ctx context.Context) (partition.Snapshot, error) {
		slot := uint64(42)
		rows := [][]any{
			{"docs", "provider:docs", "provider_status", "", "", "", "", "", "", int64(1), nil, nil, `{"name":"Docs"}`},
			{"docs", "org:org-1", "org_status", "org-1", "", "", "", "", "", int64(1), nil, nil, nil},
			{"docs", "user:u1", "user_status", "", "user", "u1", "", "", "", int64(1), nil, nil, nil},
			{"docs", "id:jwks:ext-u1", "user_identity", "", "jwks", "ext-u1", "", "", "u1", int64(1), nil, nil, `{"userId":"u1","active":true}`},
			{"docs", "mem:org-1:u1", "org_membership", "org-1", "user", "u1", "", "", "", int64(1), nil, nil, nil},
			{"docs", "pep:docs-pep", "pep_client", "", "service", "docs-pep", "", "", "", int64(1), nil, nil, `{"pepClientId":"docs-pep","authorizationMode":"user","lifecycle":"active","policyRevision":3}`},
		}
		if !revoked.Load() {
			rows = append(rows, []any{"docs", "grant:1", "role_grant", "org-1", "user", "u1", "docs.file.read", "file", "f1", int64(1), nil, nil, nil})
		} else {
			slot = 43
		}
		return partition.Snapshot{
			SourceID:  "src-pdp-1",
			Partition: "docs",
			Table:     "provider_authz_projection",
			Slot:      slot,
			Columns:   cols,
			Rows:      rows,
		}, nil
	}
	feedSrv := httptest.NewServer(partition.SnapshotHandler(token, source))
	defer feedSrv.Close()

	// Test both file-backed (DataDir) and :memory: modes.
	learner, err := pdp.Open(pdp.Config{
		Endpoint:   feedSrv.URL + "/partition",
		Token:      token,
		ProviderID: "docs",
		DataDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatalf("pdp.Open: %v", err)
	}
	defer learner.Close()

	jwtCfg := pdp.JWTConfig{JWKSURL: jwksSrv.URL, Issuer: jwksSrv.URL, Audience: "grant-test"}
	verifier, err := pdp.NewJWKSVerifier(jwtCfg, jwksSrv.Client())
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}
	engine, err := pdp.New(learner, verifier, pdp.PDPConfig{
		PEPClientID:  "docs-pep",
		MaxStaleness: time.Minute,
	})
	if err != nil {
		t.Fatalf("pdp.New: %v", err)
	}

	ctx := context.Background()

	// Before initial Sync, PDP must fail closed with 503.
	if _, _, err := engine.CheckPermission(ctx, pdp.CheckRequest{
		OrganizationID: "org-1", SubjectID: "u1", ActionID: "docs.file.read", ResourceType: "file", ResourceID: "f1",
	}); pdp.ErrorStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 before initial sync, got status=%d err=%v", pdp.ErrorStatus(err), err)
	}
	if _, err := engine.UserBatchCheck(ctx, signJWT("ext-u1", time.Now().Add(time.Hour)), "org-1", "docs", []pdp.ApplicationCheck{
		{Action: "docs.file.read", Resource: pdp.AuthorizationResource{ProviderID: "docs", ResourceType: "file", ID: "f1"}},
	}); pdp.ErrorStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on UserBatchCheck before sync, got status=%d err=%v", pdp.ErrorStatus(err), err)
	}

	// Initial Sync succeeds.
	if err := learner.Sync(ctx); err != nil {
		t.Fatalf("learner.Sync: %v", err)
	}

	// CheckPermission defaults empty SubjectType to "user".
	allowed, slot, err := engine.CheckPermission(ctx, pdp.CheckRequest{
		OrganizationID: "org-1",
		SubjectID:      "u1",
		ActionID:       "docs.file.read",
		ResourceType:   "file",
		ResourceID:     "f1",
	})
	if err != nil || !allowed || slot != 42 {
		t.Fatalf("CheckPermission: allowed=%v slot=%d err=%v", allowed, slot, err)
	}

	// Invalid CheckRequest fields and consistency return 400.
	if _, _, err := engine.CheckPermission(ctx, pdp.CheckRequest{OrganizationID: "org-1"}); pdp.ErrorStatus(err) != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing fields, got status=%d err=%v", pdp.ErrorStatus(err), err)
	}
	if _, _, err := engine.CheckPermission(ctx, pdp.CheckRequest{
		OrganizationID: "org-1", SubjectID: "u1", ActionID: "docs.file.read", ResourceType: "file", ResourceID: "f1", Consistency: "bogus",
	}); pdp.ErrorStatus(err) != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid consistency, got status=%d err=%v", pdp.ErrorStatus(err), err)
	}

	// Expired / malformed JWT returns 401.
	if _, err := engine.UserBatchCheck(ctx, signJWT("ext-u1", time.Now().Add(-time.Minute)), "org-1", "docs", []pdp.ApplicationCheck{
		{Action: "docs.file.read", Resource: pdp.AuthorizationResource{ProviderID: "docs", ResourceType: "file", ID: "f1"}},
	}); pdp.ErrorStatus(err) != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired JWT, got status=%d err=%v", pdp.ErrorStatus(err), err)
	}

	// Valid JWT UserBatchCheck allows f1 and denies f2.
	res, err := engine.UserBatchCheck(ctx, signJWT("ext-u1", time.Now().Add(time.Hour)), "org-1", "docs", []pdp.ApplicationCheck{
		{Action: "docs.file.read", Resource: pdp.AuthorizationResource{ProviderID: "docs", ResourceType: "file", ID: "f1"}},
		{Action: "docs.file.read", Resource: pdp.AuthorizationResource{ProviderID: "docs", ResourceType: "file", ID: "f2"}},
	})
	if err != nil {
		t.Fatalf("UserBatchCheck: %v", err)
	}
	if res.PEPPolicyRevision != 3 || len(res.Results) != 2 || !res.Results[0].Allowed || res.Results[1].Allowed {
		t.Fatalf("unexpected batch result: %+v", res)
	}

	// Revocation propagation: flip source, sync, verify denied.
	revoked.Store(true)
	if err := learner.Sync(ctx); err != nil {
		t.Fatalf("revocation Sync: %v", err)
	}
	allowed, slot, err = engine.CheckPermission(ctx, pdp.CheckRequest{
		OrganizationID: "org-1", SubjectID: "u1", ActionID: "docs.file.read", ResourceType: "file", ResourceID: "f1",
	})
	if err != nil || allowed || slot != 43 {
		t.Fatalf("expected denied at slot 43 after revocation, got allowed=%v slot=%d err=%v", allowed, slot, err)
	}

	// Digest helpers & exported nested types compile and behave deterministically.
	if d := pdp.CredentialDigest("raw-token"); d == "" || d != pdp.CredentialDigest("raw-token") {
		t.Fatalf("unexpected CredentialDigest: %q", d)
	}
	if d := pdp.ExposurePrincipalDigest("u1", "org-1", ""); d == "" {
		t.Fatalf("unexpected ExposurePrincipalDigest: %q", d)
	}
	var (
		_ pdp.HTTPCapability
		_ pdp.HTTPCapabilityResource
		_ pdp.HTTPResourceExtractor
		_ pdp.HTTPCredentialEvidence
		_ pdp.HTTPResourceEvidence
		_ pdp.HTTPBatchChild
		_ pdp.HTTPResponseReference
		_ pdp.HTTPRecordScope
		_ pdp.GRPCCapability
		_ pdp.GRPCCatalog
		_ pdp.GRPCCredentialEvidence
		_ pdp.QueryResponse
	)
}

func TestPDPInMemoryLongPollRefreshAndShutdown(t *testing.T) {
	const token = "pkg-pdp-longpoll-partition-token-0123456"
	fs := partition.NewFeedStore(partition.FeedConfig{})
	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "action_id", "resource_type", "resource_id", "allow", "valid_from", "valid_until", "payload_json"}
	scope := partition.Scope{SourceID: "src-lp", Table: "provider_authz_projection", Partition: "docs"}
	src := func(ctx context.Context) (partition.Snapshot, error) {
		return partition.Snapshot{
			SourceID: "src-lp", Partition: "docs", Table: "provider_authz_projection", Slot: 1, Columns: cols,
			Rows: [][]any{
				{"docs", "provider:docs", "provider_status", "", "", "", "", "", "", int64(1), nil, nil, nil},
				{"docs", "org:org-1", "org_status", "org-1", "", "", "", "", "", int64(1), nil, nil, nil},
				{"docs", "mem:org-1:u1", "org_membership", "org-1", "user", "u1", "", "", "", int64(1), nil, nil, nil},
				{"docs", "grant:1", "role_grant", "org-1", "user", "u1", "docs.read", "file", "f1", int64(1), nil, nil, nil},
			},
		}, nil
	}
	srv := httptest.NewServer(partition.FeedHandler(func(r *http.Request) (partition.ResolvedSource, error) {
		return partition.ResolvedSource{Scope: scope, Source: src, Key: token}, nil
	}, fs))
	defer srv.Close()

	// Empty DataDir uses :memory: mode.
	learner, err := pdp.Open(pdp.Config{
		Endpoint:        srv.URL + "/partition",
		Token:           token,
		ProviderID:      "docs",
		RefreshInterval: 100 * time.Millisecond,
		LongPollWait:    500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("pdp.Open: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = learner.RunRefresh(ctx, 0)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if learner.IsFresh(5 * time.Second) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !learner.IsFresh(5 * time.Second) {
		cancel()
		wg.Wait()
		_ = learner.Close()
		t.Fatal("learner did not become fresh via RunRefresh")
	}

	cancel()
	wg.Wait()
	if err := learner.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestPDPValidationGuards(t *testing.T) {
	const validToken = "valid-partition-token-at-least-32-bytes"
	jwksSrv, _ := newTestJWKS(t)

	// Open validation errors.
	badConfigs := []struct {
		name string
		cfg  pdp.Config
	}{
		{"empty provider", pdp.Config{Endpoint: "http://127.0.0.1:8080/partition", Token: validToken}},
		{"grant-management", pdp.Config{Endpoint: "http://127.0.0.1:8080/partition", Token: validToken, ProviderID: "grant-management"}},
		{"non-loopback http", pdp.Config{Endpoint: "http://grant.internal:8080/partition", Token: validToken, ProviderID: "docs"}},
		{"endpoint query", pdp.Config{Endpoint: "http://127.0.0.1:8080/partition?x=1", Token: validToken, ProviderID: "docs"}},
		{"short token", pdp.Config{Endpoint: "http://127.0.0.1:8080/partition", Token: "short", ProviderID: "docs"}},
		{"negative longPollWait", pdp.Config{Endpoint: "http://127.0.0.1:8080/partition", Token: validToken, ProviderID: "docs", LongPollWait: -time.Second}},
		{"negative refreshInterval", pdp.Config{Endpoint: "http://127.0.0.1:8080/partition", Token: validToken, ProviderID: "docs", RefreshInterval: -time.Second}},
	}
	for _, tc := range badConfigs {
		if _, err := pdp.Open(tc.cfg); err == nil {
			t.Errorf("pdp.Open(%s): expected error, got nil", tc.name)
		}
	}

	// OpenGuarded validation errors.
	if _, err := pdp.OpenGuarded(pdp.GuardedConfig{
		Binding: pdp.Binding{Partition: "grant-management"},
	}); err == nil {
		t.Error("OpenGuarded(grant-management): expected error")
	}
	if _, err := pdp.OpenGuarded(pdp.GuardedConfig{
		Binding: pdp.Binding{Partition: "docs", Table: "wrong_table"},
	}); err == nil {
		t.Error("OpenGuarded(wrong table): expected error")
	}
	if _, err := pdp.OpenGuarded(pdp.GuardedConfig{
		Binding: pdp.Binding{Partition: "docs"},
		Guard:   pdp.GuardConfig{Endpoint: "", Token: validToken},
	}); err == nil {
		t.Error("OpenGuarded(empty endpoint): expected error")
	}
	if _, err := pdp.OpenGuarded(pdp.GuardedConfig{
		Binding: pdp.Binding{Partition: "docs"},
		Guard:   pdp.GuardConfig{Endpoint: "http://127.0.0.1:8080/partition", Token: "short"},
	}); err == nil {
		t.Error("OpenGuarded(short token): expected error")
	}

	// NewJWKSVerifier rejects invalid JWTConfig and disables redirects even on custom clients.
	if _, err := pdp.NewJWKSVerifier(pdp.JWTConfig{}, nil); err == nil {
		t.Error("NewJWKSVerifier(empty): expected error")
	}
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, jwksSrv.URL, http.StatusFound)
	}))
	defer redirectSrv.Close()
	customVerifier, err := pdp.NewJWKSVerifier(pdp.JWTConfig{
		JWKSURL: redirectSrv.URL, Issuer: jwksSrv.URL, Audience: "grant-test",
	}, &http.Client{})
	if err != nil {
		t.Fatalf("NewJWKSVerifier(redirect): %v", err)
	}
	if _, err := customVerifier.Verify(context.Background(), "Bearer eyJhbGciOiJFZERTQSIsImtpZCI6ImsxIn0.eyJpc3MiOiJ4In0.sig"); err == nil {
		t.Error("expected redirect-following JWKS request to fail")
	}

	// New rejects empty PEPClientID, negative MaxStaleness, zero-value Learner/Verifier, and longPollWait >= MaxStaleness.
	learner, err := pdp.Open(pdp.Config{
		Endpoint:        "http://127.0.0.1:8080/partition",
		Token:           validToken,
		ProviderID:      "docs",
		RefreshInterval: 2 * time.Second,
		LongPollWait:    15 * time.Second,
	})
	if err != nil {
		t.Fatalf("pdp.Open: %v", err)
	}
	defer learner.Close()

	verifier, err := pdp.NewJWKSVerifier(pdp.JWTConfig{JWKSURL: jwksSrv.URL, Issuer: jwksSrv.URL, Audience: "grant-test"}, jwksSrv.Client())
	if err != nil {
		t.Fatalf("NewJWKSVerifier: %v", err)
	}
	if _, err := pdp.New(learner, verifier, pdp.PDPConfig{PEPClientID: "", MaxStaleness: time.Minute}); err == nil {
		t.Error("pdp.New(empty PEPClientID): expected error")
	}
	if _, err := pdp.New(learner, verifier, pdp.PDPConfig{PEPClientID: "pep-1", MaxStaleness: -time.Second}); err == nil {
		t.Error("pdp.New(negative MaxStaleness): expected error")
	}
	if _, err := pdp.New(&pdp.Learner{}, verifier, pdp.PDPConfig{PEPClientID: "pep-1", MaxStaleness: time.Minute}); err == nil {
		t.Error("pdp.New(zero Learner): expected error")
	}
	if _, err := pdp.New(learner, &pdp.JWKSVerifier{}, pdp.PDPConfig{PEPClientID: "pep-1", MaxStaleness: time.Minute}); err == nil {
		t.Error("pdp.New(zero JWKSVerifier): expected error")
	}
	if _, err := pdp.New(learner, verifier, pdp.PDPConfig{PEPClientID: "pep-1", MaxStaleness: 10 * time.Second}); err == nil {
		t.Error("pdp.New(longPollWait >= MaxStaleness): expected error")
	}

	// Nil-receiver and zero-value methods fail safely without panicking.
	var nilLearner *pdp.Learner
	if nilLearner.IsFresh(time.Minute) || nilLearner.ProviderID() != "" || nilLearner.Close() != nil {
		t.Error("nil Learner returned unexpected values")
	}
	if err := nilLearner.Sync(context.Background()); pdp.ErrorStatus(err) != http.StatusServiceUnavailable {
		t.Errorf("nil Learner.Sync status=%d err=%v", pdp.ErrorStatus(err), err)
	}
	var nilPDP *pdp.PDP
	if _, _, err := nilPDP.CheckPermission(context.Background(), pdp.CheckRequest{}); pdp.ErrorStatus(err) != http.StatusServiceUnavailable {
		t.Errorf("nil PDP.CheckPermission status=%d err=%v", pdp.ErrorStatus(err), err)
	}
	if _, err := (&pdp.JWKSVerifier{}).Verify(context.Background(), "Bearer tok"); pdp.ErrorStatus(err) != http.StatusServiceUnavailable {
		t.Errorf("zero JWKSVerifier.Verify status=%d err=%v", pdp.ErrorStatus(err), err)
	}
}
