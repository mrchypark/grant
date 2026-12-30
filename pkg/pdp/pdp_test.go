package pdp_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/grant/pkg/pdp"
	"github.com/mrchypark/rhiza/pkg/partition"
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
	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id", "allow", "valid_from", "valid_until", "payload_json"}
	source := func(ctx context.Context) (partition.Snapshot, error) {
		slot := uint64(42)
		rows := [][]any{
			{"docs", "provider:docs", "provider_status", "", "normalized_v2", "", nil, "", "", "", int64(1), nil, nil, `{"revision":"fixture","name":"Docs"}`},
			{"docs", "org:org-1", "org_status", "org-1", "", "", nil, "", "", "", int64(1), nil, nil, nil},
			{"docs", "user:u1", "user_status", "", "user", "u1", nil, "", "", "", int64(1), nil, nil, nil},
			{"docs", "id:jwks:ext-u1", "user_identity", "", "jwks", "ext-u1", nil, "", "", "u1", int64(1), nil, nil, `{"userId":"u1","active":true}`},
			{"docs", "mem:org-1:u1", "org_membership", "org-1", "user", "u1", nil, "", "", "", int64(1), nil, nil, nil},
			{"docs", "pep:docs-pep", "pep_client", "", "service", "docs-pep", nil, "", "", "", int64(1), nil, nil, `{"pepClientId":"docs-pep","authorizationMode":"user","lifecycle":"active","policyRevision":3}`},
		}
		if !revoked.Load() {
			rows = append(rows, []any{"docs", "grant:1", "role_binding", "org-1", "user", "u1", "role-1", "", "file", "f1", int64(1), nil, nil, nil})
			rows = append(rows, []any{"docs", "edge-1", "role_action", "", "", "", "role-1", "docs.file.read", "", "", int64(1), nil, nil, nil})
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
	var disconnected atomic.Bool
	var voterCalls atomic.Int32
	feed := partition.SnapshotHandler(token, source)
	feedSrv := newPartitionTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if disconnected.Load() {
			voterCalls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		feed.ServeHTTP(w, r)
	}))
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

	disconnected.Store(true)
	if _, err := learner.Query(ctx, "linearizable", "SELECT 1"); err == nil || pdp.ErrorStatus(err) != 400 {
		t.Fatalf("linearizable query: %v", err)
	}
	if _, _, err := learner.GetActiveHTTPCapabilityCatalog(ctx, "linearizable"); err == nil || pdp.ErrorStatus(err) != 400 {
		t.Fatalf("linearizable catalog: %v", err)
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
	for _, consistency := range []string{"bogus", "linearizable"} {
		if _, _, err := engine.CheckPermission(ctx, pdp.CheckRequest{
			OrganizationID: "org-1", SubjectID: "u1", ActionID: "docs.file.read", ResourceType: "file", ResourceID: "f1", Consistency: consistency,
		}); pdp.ErrorStatus(err) != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid consistency, got status=%d err=%v", pdp.ErrorStatus(err), err)
		}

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

	// A source mutation alone does not update a disconnected local view.
	revoked.Store(true)
	allowed, slot, err = engine.CheckPermission(ctx, pdp.CheckRequest{OrganizationID: "org-1", SubjectID: "u1", ActionID: "docs.file.read", ResourceType: "file", ResourceID: "f1", Consistency: "local"})
	if err != nil || !allowed || slot != 42 {
		t.Fatalf("fresh local view before installation: allowed=%v slot=%d err=%v", allowed, slot, err)
	}
	if n := voterCalls.Load(); n != 0 {
		t.Fatalf("disconnected operations attempted %d voter calls", n)
	}
	disconnected.Store(false)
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
	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id", "allow", "valid_from", "valid_until", "payload_json"}
	scope := partition.Scope{SourceID: "src-lp", Table: "provider_authz_projection", Partition: "docs"}
	src := func(ctx context.Context) (partition.Snapshot, error) {
		return partition.Snapshot{
			SourceID: "src-lp", Partition: "docs", Table: "provider_authz_projection", Slot: 1, Columns: cols,
			Rows: [][]any{
				{"docs", "provider:docs", "provider_status", "", "normalized_v2", "", nil, "", "", "", int64(1), nil, nil, `{"revision":"fixture"}`},
				{"docs", "org:org-1", "org_status", "org-1", "", "", nil, "", "", "", int64(1), nil, nil, nil},
				{"docs", "mem:org-1:u1", "org_membership", "org-1", "user", "u1", nil, "", "", "", int64(1), nil, nil, nil},
				{"docs", "grant:1", "role_binding", "org-1", "user", "u1", "r1", "", "file", "f1", int64(1), nil, nil, nil},
				{"docs", "ra:1", "role_action", "", "", "", "r1", "docs.read", "", "", int64(1), nil, nil, nil},
			},
		}, nil
	}
	srv := newPartitionTestServer(partition.FeedHandler(func(r *http.Request) (partition.ResolvedSource, error) {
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

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestPDPRecordScopeTiersAndResponseAuthorization(t *testing.T) {
	const token = "pkg-pdp-record-scope-token-0123456789"
	jwksSrv, signJWT := newTestJWKS(t)

	actionID := "patch-data.plant.read"
	listCap := pdp.HTTPCapability{
		CapabilityID: "plants.list",
		Version:      1,
		Enabled:      true,
		AccessMode:   "authorized",
		Method:       "GET",
		PathTemplate: "/api/collections/plants/records",
		ActionID:     &actionID,
		Resource: &pdp.HTTPCapabilityResource{
			ResourceType: "plant",
			ID:           pdp.HTTPResourceExtractor{Kind: "constant", Value: "plants"},
		},
		Query: pdp.HTTPQueryPolicy{
			Mode: "exact",
			Parameters: []pdp.HTTPQueryParameter{
				{Name: "filter", Format: "text", MaxBytes: 4096},
				{Name: "expand", Format: "text", MaxBytes: 4096},
			},
		},
		Request:        pdp.HTTPRequestPolicy{Body: "none", MaxBytes: 0, ForwardHeaders: []string{}},
		Response:       pdp.HTTPResponsePolicy{MaxBytes: 1 << 20, ForwardHeaders: []string{}, Redirects: "deny"},
		ContractDigest: sha256Hex("plants.list.v1"),
		RecordScope: &pdp.HTTPRecordScopePolicy{
			FilterParameter: "filter",
			RowKey:          "id",
			Grammar:         "fexpr",
			MaxIDs:          2,
			MaxFilterBytes:  8192,
			AllowedFields:   []string{"id", "name"},
			ContainerScope: &pdp.HTTPRecordScopeContainer{
				ResourceType: "collection",
				ResourceID:   "plants",
				ActionID:     actionID,
				TenantField:  "organization",
			},
			ResponseEnvelope: &pdp.HTTPRecordScopeEnvelope{
				RecordsPointer: "/items",
			},
		},
		ResponseAuthorization: &pdp.HTTPResponseAuthorization{
			RootKey:            "plant",
			RecordsPointer:     "/items",
			ExpansionField:     "expand",
			QueryParameter:     "expand",
			MaxDepth:           2,
			MaxRecords:         100,
			UnauthorizedPolicy: "omit",
		},
	}
	respResources := []pdp.HTTPResponseResource{
		{
			Key: "plant", ActionID: actionID, ResourceType: "plant",
			IDField: "id", IDFormat: "asciiToken", IdentityField: "collectionName", IdentityValue: "plants",
			Relations: []pdp.HTTPResponseRelation{{Field: "owner", TargetKey: "owner"}},
		},
		{
			Key: "owner", ActionID: "patch-data.owner.read", ResourceType: "owner",
			IDField: "id", IDFormat: "asciiToken", IdentityField: "collectionName", IdentityValue: "owners",
		},
	}
	catalogJSON, err := json.Marshal(map[string]any{
		"capabilities":      []pdp.HTTPCapability{listCap},
		"responseResources": respResources,
	})
	if err != nil {
		t.Fatal(err)
	}
	catalogDigest := sha256Hex(string(catalogJSON))
	catPayload, _ := json.Marshal(map[string]any{
		"generation":    1,
		"catalogDigest": catalogDigest,
		"activatedAt":   "2026-12-25T00:00:00Z",
		"canonicalJson": string(catalogJSON),
	})

	// mode: 1 = Tier 1 (2 IDs), 2 = Tier 2 (3 IDs > MaxIDs=2 -> overflow), 3 = Tier 0 (container grant)
	var mode atomic.Int32
	mode.Store(1)
	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id", "allow", "valid_from", "valid_until", "payload_json"}
	source := func(ctx context.Context) (partition.Snapshot, error) {
		m := mode.Load()
		rows := [][]any{
			{"patch-data", "provider:patch-data", "provider_status", "", "normalized_v2", "", nil, "", "", "", int64(1), nil, nil, `{"revision":"fixture"}`},
			{"patch-data", "org:org-1", "org_status", "org-1", "", "", nil, "", "", "", int64(1), nil, nil, nil},
			{"patch-data", "id:jwks:ext-u1", "user_identity", "", "jwks", "ext-u1", nil, "", "", "u1", int64(1), nil, nil, `{"userId":"u1","active":true}`},
			{"patch-data", "mem:org-1:u1", "org_membership", "org-1", "user", "u1", nil, "", "", "", int64(1), nil, nil, nil},
			{"patch-data", "pep:pep-1", "pep_client", "", "service", "pep-1", nil, "", "", "", int64(1), nil, nil, `{"pepClientId":"pep-1","authorizationMode":"user","lifecycle":"active","policyRevision":5}`},
			{"patch-data", "http_cap_active:patch-data", "http_capability_active", "", "", "", nil, "", "", "", int64(1), nil, nil, string(catPayload)},
			{"patch-data", "grant:p1", "role_binding", "org-1", "user", "u1", "r2", "", "plant", "p1", int64(1), nil, nil, nil},
			{"patch-data", "ra:2", "role_action", "", "", "", "r2", actionID, "", "", int64(1), nil, nil, nil},
			{"patch-data", "grant:p2", "role_binding", "org-1", "user", "u1", "r3", "", "plant", "p2", int64(1), nil, nil, nil},
			{"patch-data", "ra:3", "role_action", "", "", "", "r3", actionID, "", "", int64(1), nil, nil, nil},
			{"patch-data", "grant:o1", "role_binding", "org-1", "user", "u1", "r4", "", "owner", "o1", int64(1), nil, nil, nil},
			{"patch-data", "ra:4", "role_action", "", "", "", "r4", "patch-data.owner.read", "", "", int64(1), nil, nil, nil},
		}
		if m >= 2 {
			rows = append(rows, []any{"patch-data", "grant:p3", "role_binding", "org-1", "user", "u1", "role-2", "", "plant", "p3", int64(1), nil, nil, nil})
			rows = append(rows, []any{"patch-data", "edge-2", "role_action", "", "", "", "role-2", actionID, "", "", int64(1), nil, nil, nil})
		}
		if m == 3 {
			rows = append(rows, []any{"patch-data", "grant:container", "role_binding", "org-1", "user", "u1", "role-3", "", "collection", "plants", int64(1), nil, nil, nil})
			rows = append(rows, []any{"patch-data", "edge-3", "role_action", "", "", "", "role-3", actionID, "", "", int64(1), nil, nil, nil})
		}
		return partition.Snapshot{
			SourceID: "src-rs", Partition: "patch-data", Table: "provider_authz_projection", Slot: uint64(10 + m), Columns: cols, Rows: rows,
		}, nil
	}
	feedSrv := newPartitionTestServer(partition.SnapshotHandler(token, source))
	defer feedSrv.Close()

	learner, err := pdp.Open(pdp.Config{Endpoint: feedSrv.URL + "/partition", Token: token, ProviderID: "patch-data"})
	if err != nil {
		t.Fatal(err)
	}
	defer learner.Close()
	ctx := context.Background()
	if err := learner.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	verifier, err := pdp.NewJWKSVerifier(pdp.JWTConfig{JWKSURL: jwksSrv.URL, Issuer: jwksSrv.URL, Audience: "grant-test"}, jwksSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	engine, err := pdp.New(learner, verifier, pdp.PDPConfig{PEPClientID: "pep-1", MaxStaleness: time.Minute})
	if err != nil {
		t.Fatal(err)
	}

	// 1. ActiveHttpCapabilityCatalog must preserve ResponseResources.
	cat, err := engine.ActiveHttpCapabilityCatalog(ctx, "patch-data")
	if err != nil || len(cat.ResponseResources) != 2 {
		t.Fatalf("expected 2 ResponseResources in projected catalog, got len=%d err=%v", len(cat.ResponseResources), err)
	}

	bearer := signJWT("ext-u1", time.Now().Add(time.Hour))
	emptyHash := sha256Hex("")
	baseInput := pdp.HTTPDecisionInput{
		WireVersion:              2,
		PEPPolicyRevision:        5,
		ProviderID:               "patch-data",
		PEPClientID:              "pep-1",
		CatalogGeneration:        1,
		CatalogDigest:            catalogDigest,
		CapabilityID:             "plants.list",
		CapabilityVersion:        1,
		ContractDigest:           listCap.ContractDigest,
		Method:                   "GET",
		CanonicalPath:            "/api/collections/plants/records",
		CanonicalQuery:           "expand=owner",
		CanonicalQueryDigest:     sha256Hex("expand=owner"),
		ForwardedHeaderDigest:    emptyHash,
		BodyDigest:               emptyHash,
		BodyLength:               0,
		ProviderCredentialDigest: pdp.CredentialDigest(bearer),
		ResourceEvidence:         pdp.HTTPResourceEvidence{Kind: "constant", CanonicalValue: "plants"},
		ResourceType:             "plant",
		ResourceID:               "plants",
		RequestBinding:           "0123456789abcdef01234567",
	}

	// 2. Tier 1: DecideHttpCapability returns 2 sorted IDs, and ResolveRecordScope caches by slot.
	dec1, err := engine.DecideHttpCapability(ctx, bearer, "org-1", baseInput)
	if err != nil || !dec1.Allowed || dec1.RecordScope == nil || dec1.RecordScope.Overflow || dec1.RecordScope.ContainerAllowed || len(dec1.RecordScope.IDs) != 2 {
		t.Fatalf("Tier 1 DecideHttpCapability: dec=%+v err=%v", dec1, err)
	}
	snap1, err := engine.ResolveRecordScope(ctx, bearer, "org-1", "patch-data", "plants.list", 1)
	if err != nil || snap1.Slot() != 11 || snap1.Len() != 2 || !snap1.Contains("p1") || snap1.Contains("p99") {
		t.Fatalf("Tier 1 ResolveRecordScope: snap=%+v err=%v", snap1, err)
	}
	// Second call on same slot returns cached immutable ScopeSnapshot pointer.
	snap1Again, err := engine.ResolveRecordScope(ctx, bearer, "org-1", "patch-data", "plants.list", 1)
	if err != nil || snap1Again != snap1 {
		t.Fatalf("expected slot-pinned cache hit returning same snapshot pointer")
	}

	// 3. ResponseAuthorization: VerifyResponseReferences returns per-ref allow mask (p1 allowed, o1 allowed, o2 denied).
	parent0 := uint64(0)
	refs := []pdp.HTTPResponseReference{
		{ResourceKey: "plant", ID: "p1"},
		{ResourceKey: "owner", ID: "o1", ParentIndex: &parent0, RelationField: "owner"},
		{ResourceKey: "owner", ID: "o2", ParentIndex: &parent0, RelationField: "owner"},
	}
	refsCanonical := `[{"id":"p1","resourceKey":"plant"},{"id":"o1","parentIndex":0,"relationField":"owner","resourceKey":"owner"},{"id":"o2","parentIndex":0,"relationField":"owner","resourceKey":"owner"}]`
	respInput := baseInput
	respInput.ResponseDigest = sha256Hex(`{"items":[]}`)
	respInput.ResponseLength = 12
	respInput.ResponseReferences = refs
	respInput.ResponseReferencesDigest = sha256Hex(refsCanonical)

	mask, allOK, err := engine.VerifyResponseReferences(ctx, bearer, "org-1", respInput)
	if err != nil || allOK || len(mask) != 3 || !mask[0] || !mask[1] || mask[2] {
		t.Fatalf("VerifyResponseReferences: mask=%v allOK=%v err=%v", mask, allOK, err)
	}
	// DecideHttpCapability with unauthorized child returns Allowed: false, Reason: "response_denied".
	decDenied, err := engine.DecideHttpCapability(ctx, bearer, "org-1", respInput)
	if err != nil || decDenied.Allowed || decDenied.Reason != "response_denied" {
		t.Fatalf("DecideHttpCapability response_denied: dec=%+v err=%v", decDenied, err)
	}
	// DecideHttpCapability with all-allowed refs succeeds with Reason: "response_allowed".
	okRefs := refs[:2]
	okRefsCanonical := `[{"id":"p1","resourceKey":"plant"},{"id":"o1","parentIndex":0,"relationField":"owner","resourceKey":"owner"}]`
	respInputOK := respInput
	respInputOK.ResponseReferences = okRefs
	respInputOK.ResponseReferencesDigest = sha256Hex(okRefsCanonical)
	decResp, err := engine.DecideHttpCapability(ctx, bearer, "org-1", respInputOK)
	if err != nil || !decResp.Allowed || decResp.Reason != "response_allowed" {
		t.Fatalf("DecideHttpCapability response_allowed: dec=%+v err=%v", decResp, err)
	}

	// 4. Tier 2: 3 IDs > MaxIDs(2) with ResponseEnvelope -> overflow: true (and ResolveRecordScope returns all 3).
	mode.Store(2)
	if err := learner.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	dec2, err := engine.DecideHttpCapability(ctx, bearer, "org-1", baseInput)
	if err != nil || !dec2.Allowed || dec2.RecordScope == nil || !dec2.RecordScope.Overflow {
		t.Fatalf("Tier 2 overflow DecideHttpCapability: dec=%+v err=%v", dec2, err)
	}
	snap2, err := engine.ResolveRecordScope(ctx, bearer, "org-1", "patch-data", "plants.list", 1)
	if err != nil || snap2.Slot() != 12 || snap2.Len() != 3 {
		t.Fatalf("Tier 2 ResolveRecordScope: snap=%+v err=%v", snap2, err)
	}

	// 5. Tier 0: ContainerScope grant -> containerAllowed: true, 0 IDs pushed.
	mode.Store(3)
	if err := learner.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	dec0, err := engine.DecideHttpCapability(ctx, bearer, "org-1", baseInput)
	if err != nil || !dec0.Allowed || dec0.RecordScope == nil || !dec0.RecordScope.ContainerAllowed || len(dec0.RecordScope.IDs) != 0 {
		t.Fatalf("Tier 0 container DecideHttpCapability: dec=%+v err=%v", dec0, err)
	}
	snap0, err := engine.ResolveRecordScope(ctx, bearer, "org-1", "patch-data", "plants.list", 1)
	if err != nil || !snap0.ContainerAllowed() || !snap0.Contains("any-plant") {
		t.Fatalf("Tier 0 ResolveRecordScope: snap=%+v err=%v", snap0, err)
	}
	feedSrv.Close()
	if cached, err := engine.ResolveRecordScope(ctx, bearer, "org-1", "patch-data", "plants.list", 1); err != nil || cached == nil || !cached.ContainerAllowed() || !cached.Contains("any-plant") {
		t.Fatalf("fresh disconnected scope: %v", err)
	}
}

func TestPDPWindowBoundaryAndGroupEmptyOverflow(t *testing.T) {
	const token = "pkg-pdp-window-boundary-token-0123456"
	jwksSrv, signJWT := newTestJWKS(t)

	actionID := "patch-data.plant.read"
	listCap := pdp.HTTPCapability{
		CapabilityID: "plants.list",
		Version:      1,
		Enabled:      true,
		AccessMode:   "authorized",
		Method:       "GET",
		PathTemplate: "/api/collections/plants/records",
		ActionID:     &actionID,
		Resource: &pdp.HTTPCapabilityResource{
			ResourceType: "plant",
			ID:           pdp.HTTPResourceExtractor{Kind: "constant", Value: "plants"},
		},
		Query:          pdp.HTTPQueryPolicy{Mode: "exact", Parameters: []pdp.HTTPQueryParameter{{Name: "filter", Format: "text", MaxBytes: 4096}}},
		Request:        pdp.HTTPRequestPolicy{Body: "none", ForwardHeaders: []string{}},
		Response:       pdp.HTTPResponsePolicy{MaxBytes: 1 << 20, ForwardHeaders: []string{}, Redirects: "deny"},
		ContractDigest: sha256Hex("plants.list.noenv"),
		RecordScope: &pdp.HTTPRecordScopePolicy{
			FilterParameter: "filter",
			RowKey:          "id",
			Grammar:         "fexpr",
			MaxIDs:          1,
			MaxFilterBytes:  8192,
			AllowedFields:   []string{"id"},
			ContainerScope: &pdp.HTTPRecordScopeContainer{
				ResourceType: "collection",
				ResourceID:   "plants",
				ActionID:     actionID,
			},
		},
	}
	catalogJSON, _ := json.Marshal(map[string]any{"capabilities": []pdp.HTTPCapability{listCap}})
	catalogDigest := sha256Hex(string(catalogJSON))
	catPayload, _ := json.Marshal(map[string]any{
		"generation": 1, "catalogDigest": catalogDigest, "activatedAt": "2026-12-25T00:00:00Z", "canonicalJson": string(catalogJSON),
	})

	var shortExpiry atomic.Value
	shortExpiry.Store(time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano))
	var futureStart atomic.Value
	futureStart.Store(time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano))
	var scenario atomic.Int32
	scenario.Store(1) // 1 = expiring container grant; 2 = future valid_from + group/org overflow without envelope; 3 = empty set

	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id", "allow", "valid_from", "valid_until", "payload_json"}
	source := func(ctx context.Context) (partition.Snapshot, error) {
		sc := scenario.Load()
		rows := [][]any{
			{"patch-data", "provider:patch-data", "provider_status", "", "normalized_v2", "", nil, "", "", "", int64(1), nil, nil, `{"revision":"fixture"}`},
			{"patch-data", "org:org-1", "org_status", "org-1", "", "", nil, "", "", "", int64(1), nil, nil, nil},
			{"patch-data", "id:jwks:ext-u1", "user_identity", "", "jwks", "ext-u1", nil, "", "", "u1", int64(1), nil, nil, `{"userId":"u1","active":true}`},
			{"patch-data", "mem:org-1:u1", "org_membership", "org-1", "user", "u1", nil, "", "", "", int64(1), nil, nil, nil},
			{"patch-data", "gmem:org-1:g1:u1", "group_membership", "org-1", "g1", "u1", nil, "", "", "", int64(1), nil, nil, nil},
			{"patch-data", "pep:pep-1", "pep_client", "", "service", "pep-1", nil, "", "", "", int64(1), nil, nil, `{"pepClientId":"pep-1","authorizationMode":"user","lifecycle":"active","policyRevision":1}`},
			{"patch-data", "http_cap_active:patch-data", "http_capability_active", "", "", "", nil, "", "", "", int64(1), nil, nil, string(catPayload)},
		}
		switch sc {
		case 1:
			rows = append(rows, []any{"patch-data", "grant:c1", "role_binding", "org-1", "user", "u1", "role-4", "", "collection", "plants", int64(1), nil, shortExpiry.Load().(string), nil})
			rows = append(rows, []any{"patch-data", "edge-4", "role_action", "", "", "", "role-4", actionID, "", "", int64(1), nil, nil, nil})
		case 2:
			rows = append(rows,
				[]any{"patch-data", "grant:g1", "role_binding", "org-1", "group", "g1", "r5", "", "plant", "p-group", int64(1), nil, nil, nil},
				[]any{"patch-data", "ra:5", "role_action", "", "", "", "r5", actionID, "", "", int64(1), nil, nil, nil},
				[]any{"patch-data", "grant:org1", "role_binding", "org-1", "organization", "org-1", "r6", "", "plant", "p-org", int64(1), futureStart.Load().(string), nil, nil},
				[]any{"patch-data", "ra:6", "role_action", "", "", "", "r6", actionID, "", "", int64(1), nil, nil, nil},
			)
		}
		return partition.Snapshot{
			SourceID: "src-win", Partition: "patch-data", Table: "provider_authz_projection", Slot: uint64(20 + sc), Columns: cols, Rows: rows,
		}, nil
	}
	feedSrv := newPartitionTestServer(partition.SnapshotHandler(token, source))
	defer feedSrv.Close()

	learner, err := pdp.Open(pdp.Config{Endpoint: feedSrv.URL + "/partition", Token: token, ProviderID: "patch-data"})
	if err != nil {
		t.Fatal(err)
	}
	defer learner.Close()
	ctx := context.Background()
	verifier, err := pdp.NewJWKSVerifier(pdp.JWTConfig{JWKSURL: jwksSrv.URL, Issuer: jwksSrv.URL, Audience: "grant-test"}, jwksSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	engine, err := pdp.New(learner, verifier, pdp.PDPConfig{PEPClientID: "pep-1", MaxStaleness: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	bearer := signJWT("ext-u1", time.Now().Add(time.Hour))
	// Warm JWKS cache before timing-sensitive window assertions.
	if _, err := verifier.Verify(ctx, bearer); err != nil {
		t.Fatal(err)
	}

	// 1. ContainerScope with short valid_until must expire without a slot change.
	shortExpiry.Store(time.Now().UTC().Add(500 * time.Millisecond).Format(time.RFC3339Nano))
	if err := learner.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	s1, err := engine.ResolveRecordScope(ctx, bearer, "org-1", "patch-data", "plants.list", 1)
	if err != nil || !s1.ContainerAllowed() || s1.NextWindowBoundary().IsZero() {
		t.Fatalf("expected active expiring container scope, got allowed=%v boundary=%v err=%v", s1.ContainerAllowed(), s1.NextWindowBoundary(), err)
	}
	time.Sleep(600 * time.Millisecond)
	s1After, err := engine.ResolveRecordScope(ctx, bearer, "org-1", "patch-data", "plants.list", 1)
	if err != nil || s1After.ContainerAllowed() {
		t.Fatalf("expected container scope expired on same slot, got allowed=%v err=%v", s1After.ContainerAllowed(), err)
	}

	// 2. Group grant active now + org grant future valid_from -> starts as 1 ID, becomes 2 IDs on same slot -> 503 without ResponseEnvelope.
	futureStart.Store(time.Now().UTC().Add(500 * time.Millisecond).Format(time.RFC3339Nano))
	scenario.Store(2)
	if err := learner.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	s2Before, err := engine.ResolveRecordScope(ctx, bearer, "org-1", "patch-data", "plants.list", 1)
	if err != nil || s2Before.Len() != 1 || s2Before.NextWindowBoundary().IsZero() {
		t.Fatalf("expected 1 ID before futureStart with boundary set, got len=%d boundary=%v err=%v", s2Before.Len(), s2Before.NextWindowBoundary(), err)
	}
	time.Sleep(600 * time.Millisecond)
	s2, err := engine.ResolveRecordScope(ctx, bearer, "org-1", "patch-data", "plants.list", 1)
	if err != nil || s2.Len() != 2 {
		t.Fatalf("expected 2 IDs (group + org) after futureStart on same slot, got len=%d err=%v", s2.Len(), err)
	}
	emptyHash := sha256Hex("")
	decOverflowErr := pdp.HTTPDecisionInput{
		WireVersion: 2, PEPPolicyRevision: 1, ProviderID: "patch-data", PEPClientID: "pep-1",
		CatalogGeneration: 1, CatalogDigest: catalogDigest, CapabilityID: "plants.list", CapabilityVersion: 1,
		ContractDigest: listCap.ContractDigest, Method: "GET", CanonicalPath: "/api/collections/plants/records",
		CanonicalQueryDigest: emptyHash, ForwardedHeaderDigest: emptyHash, BodyDigest: emptyHash,
		ProviderCredentialDigest: pdp.CredentialDigest(bearer),
		ResourceEvidence:         pdp.HTTPResourceEvidence{Kind: "constant", CanonicalValue: "plants"},
		ResourceType:             "plant", ResourceID: "plants", RequestBinding: "0123456789abcdef01234567",
	}
	if _, err := engine.DecideHttpCapability(ctx, bearer, "org-1", decOverflowErr); pdp.ErrorStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when exceeding MaxIDs without ResponseEnvelope, got status=%d err=%v", pdp.ErrorStatus(err), err)
	}

	// 3. Empty authorized set returns Allowed: true with empty IDs slice.
	scenario.Store(3)
	if err := learner.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	decEmpty, err := engine.DecideHttpCapability(ctx, bearer, "org-1", decOverflowErr)
	if err != nil || !decEmpty.Allowed || decEmpty.RecordScope == nil || len(decEmpty.RecordScope.IDs) != 0 || decEmpty.RecordScope.Overflow || decEmpty.RecordScope.ContainerAllowed {
		t.Fatalf("expected empty RecordScope, got dec=%+v err=%v", decEmpty, err)
	}
}

func TestAuthorizationResourceUnmarshalBothKeyFormats(t *testing.T) {
	// Wire JSON format (provider, type, id).
	var wire pdp.ApplicationCheck
	if err := json.Unmarshal([]byte(`{"action":"docs.read","resource":{"provider":"docs","type":"file","id":"f1"}}`), &wire); err != nil {
		t.Fatalf("wire unmarshal: %v", err)
	}
	if wire.Resource.ProviderID != "docs" || wire.Resource.ResourceType != "file" || wire.Resource.ID != "f1" {
		t.Fatalf("unexpected wire resource: %+v", wire.Resource)
	}
	// Canonical Go JSON format (providerId, resourceType, id).
	var canon pdp.ApplicationCheck
	if err := json.Unmarshal([]byte(`{"action":"docs.read","resource":{"providerId":"docs","resourceType":"file","id":"f1"}}`), &canon); err != nil {
		t.Fatalf("canonical unmarshal: %v", err)
	}
	if canon.Resource != wire.Resource {
		t.Fatalf("canonical mismatch: %+v != %+v", canon.Resource, wire.Resource)
	}
	// Conflicting aliases must fail.
	var bad pdp.AuthorizationResource
	if err := json.Unmarshal([]byte(`{"provider":"a","providerId":"b","type":"file","id":"f1"}`), &bad); err == nil {
		t.Fatal("expected error for conflicting provider/providerId")
	}
	if err := json.Unmarshal([]byte(`{"provider":"a","type":"file","resourceType":"doc","id":"f1"}`), &bad); err == nil {
		t.Fatal("expected error for conflicting type/resourceType")
	}
}

// Match the voter HTTP limits so the fixture and learner negotiate the same paging format.
func newPartitionTestServer(handler http.Handler) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := partition.WithLimits(r.Context(), partition.Limits{MaxRows: 70000, MaxBytes: 64 << 20, PageRows: 4096, PageBytes: 16 << 20})
		handler.ServeHTTP(w, r.WithContext(ctx))
	}))
}
