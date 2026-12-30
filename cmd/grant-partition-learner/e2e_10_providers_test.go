package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/grant/internal/grant"
	"github.com/mrchypark/rhiza/pkg/partition"
)

type fakeProviderSpec struct {
	id         string
	pepID      string
	token      string
	orgID      string
	httpAction string
	httpMethod string
	httpPath   string
	resType    string
	resID      string
	hasGRPC    bool
	grpcMethod string
	grpcAction string
	useGroup   bool
	groupID    string
	dataDir    string
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestE2E10FakeProvidersPartitionLearner(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	// 1. Real EdDSA JWKS server.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		issuer   = "https://idp.e2e.local"
		audience = "grant"
		kid      = "k-10p"
		extSub   = "ext-alice"
		userID   = "user-alice"
		appKey   = "e2e-app-auth-key-0123456789abcdef"
	)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": kid,
				"x": base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
	defer jwksSrv.Close()

	signToken := func(sub, iss, aud string, exp time.Time) string {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT","kid":"` + kid + `"}`))
		payload, err := json.Marshal(map[string]any{
			"iss": iss, "aud": aud, "sub": sub, "azp": "e2e-web",
			"exp": exp.Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		si := hdr + "." + base64.RawURLEncoding.EncodeToString(payload)
		sig := ed25519.Sign(priv, []byte(si))
		return si + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	aliceToken := signToken(extSub, issuer, audience, time.Now().Add(time.Hour))
	authHeader := "Bearer " + aliceToken
	credDigest := grant.CredentialDigest(authHeader)

	// 2. Define 10 diverse fake providers (HTTP + gRPC endpoints, distinct grpcAction on analytics, file-backed DataDir on files).
	providers := []fakeProviderSpec{
		{id: "billing", pepID: "pep-billing", orgID: "org-1", httpAction: "billing.invoice.write", httpMethod: "POST", httpPath: "/v1/invoices", resType: "invoice", resID: "inv-1", hasGRPC: true, grpcMethod: "/billing.Service/IssueInvoice", grpcAction: "billing.invoice.write"},
		{id: "orders", pepID: "pep-orders", orgID: "org-1", httpAction: "orders.order.read", httpMethod: "GET", httpPath: "/v1/orders/ord-42", resType: "order", resID: "ord-42", useGroup: true, groupID: "grp-ops"},
		{id: "inventory", pepID: "pep-inventory", orgID: "org-2", httpAction: "inventory.stock.write", httpMethod: "PUT", httpPath: "/v2/warehouses/wh-seoul/stock", resType: "warehouse", resID: "wh-seoul", hasGRPC: true, grpcMethod: "/inventory.Service/Reserve", grpcAction: "inventory.stock.write"},
		{id: "analytics", pepID: "pep-analytics", orgID: "org-1", httpAction: "analytics.query.run", httpMethod: "POST", httpPath: "/v1/queries", resType: "dataset", resID: "ds-sales", hasGRPC: true, grpcMethod: "/analytics.Service/RunSQL", grpcAction: "analytics.grpc.run"},
		{id: "search", pepID: "pep-search", orgID: "org-1", httpAction: "search.index.query", httpMethod: "GET", httpPath: "/v1/search", resType: "index", resID: "idx-prod", hasGRPC: true, grpcMethod: "/search.Service/Query", grpcAction: "search.index.query", useGroup: true, groupID: "grp-readers"},
		{id: "notifications", pepID: "pep-notifications", orgID: "org-1", httpAction: "notifications.send", httpMethod: "POST", httpPath: "/v1/messages", resType: "channel", resID: "ch-alerts"},
		{id: "reports", pepID: "pep-reports", orgID: "org-2", httpAction: "reports.export.read", httpMethod: "GET", httpPath: "/v1/reports/rep-q4/export", resType: "report", resID: "rep-q4", hasGRPC: true, grpcMethod: "/reports.Service/Export", grpcAction: "reports.export.read"},
		{id: "webhooks", pepID: "pep-webhooks", orgID: "org-1", httpAction: "webhooks.hook.update", httpMethod: "PATCH", httpPath: "/v2/webhooks/wh-007", resType: "webhook", resID: "wh-007"},
		{id: "audit", pepID: "pep-audit", orgID: "org-1", httpAction: "audit.event.read", httpMethod: "GET", httpPath: "/v1/events", resType: "stream", resID: "str-sec", hasGRPC: true, grpcMethod: "/audit.Service/Read", grpcAction: "audit.event.read"},
		{id: "files", pepID: "pep-files", orgID: "org-1", httpAction: "files.object.write", httpMethod: "PUT", httpPath: "/v1/buckets/objects/obj-a", resType: "object", resID: "obj-a", dataDir: t.TempDir()},
	}
	for i := range providers {
		providers[i].token = fmt.Sprintf("part-token-%02d-0123456789abcdef012345", i+1)
	}

	cols := []string{
		"partition_id", "entry_key", "entry_kind", "organization_id",
		"subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id",
		"allow", "valid_from", "valid_until", "payload_json",
	}

	type providerState struct {
		slot          uint64
		bindingActive bool
		orgActive     bool
		httpCatalog   grant.StageHttpCapabilityGeneration
		grpcCatalog   grant.StageGRPCCapabilityGeneration
		httpPayload   string
		grpcPayload   string
		scope         partition.Scope
	}

	var mu sync.Mutex
	states := make(map[string]*providerState, len(providers))
	byToken := make(map[string]fakeProviderSpec, len(providers))

	nowRFC := time.Now().UTC().Format(time.RFC3339Nano)
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)

	for _, p := range providers {
		actionPtr := p.httpAction
		httpCap := grant.HttpCapability{
			CapabilityID: p.id + "-http-1",
			Version:      1,
			Enabled:      true,
			AccessMode:   grant.HttpCapabilityAccessMode("authorized"),
			Method:       p.httpMethod,
			PathTemplate: p.httpPath,
			ActionID:     &actionPtr,
			Resource: &grant.HttpCapabilityResource{
				ResourceType: p.resType,
				ID:           grant.HttpResourceExtractor{Kind: "constant", Value: p.resID},
			},
			Query:    grant.HttpQueryPolicy{Mode: "exact"},
			Request:  grant.HttpRequestPolicy{Body: "none", MaxBytes: 4096, ForwardHeaders: []string{}},
			Response: grant.HttpResponsePolicy{MaxBytes: 4096, ForwardHeaders: []string{}, Redirects: "deny"},
		}
		httpCap.ContractDigest, err = grant.HttpCapabilityContractDigest(httpCap)
		if err != nil {
			t.Fatalf("%s http contract digest: %v", p.id, err)
		}
		httpStage := grant.StageHttpCapabilityGeneration{
			SchemaVersion: 1,
			Generation:    1,
			Capabilities:  []grant.HttpCapability{httpCap},
		}
		httpDigest, err := grant.HttpCapabilityCatalogDigest(p.id, httpStage)
		if err != nil {
			t.Fatalf("%s http digest: %v", p.id, err)
		}
		httpStage.CatalogDigest = httpDigest
		httpCanonJSON, err := json.Marshal(map[string]any{"capabilities": httpStage.Capabilities})
		if err != nil {
			t.Fatal(err)
		}
		httpPayload, err := json.Marshal(map[string]any{
			"generation":    1,
			"catalogDigest": httpDigest,
			"activatedAt":   nowRFC,
			"canonicalJson": string(httpCanonJSON),
		})
		if err != nil {
			t.Fatal(err)
		}

		st := &providerState{
			slot:          1,
			bindingActive: true,
			orgActive:     true,
			httpCatalog:   httpStage,
			httpPayload:   string(httpPayload),
			scope:         partition.Scope{SourceID: "e2e-voter-cluster/v1", Table: grant.AuthzProjectionTable, Partition: p.id},
		}

		if p.hasGRPC {
			grpcCap := grant.GRPCCapability{
				CapabilityID:     p.id + "-grpc-1",
				Version:          1,
				Enabled:          true,
				FullMethod:       p.grpcMethod,
				DescriptorDigest: sha256Hex("desc:" + p.id),
				ActionID:         p.grpcAction,
				ResourceType:     p.resType,
				ResourceID:       p.resID,
				MaxMessageBytes:  4096,
			}
			grpcCap.ContractDigest, err = grant.GRPCCapabilityContractDigest(grpcCap)
			if err != nil {
				t.Fatalf("%s grpc contract digest: %v", p.id, err)
			}
			grpcStage := grant.StageGRPCCapabilityGeneration{
				SchemaVersion: 1,
				Generation:    1,
				Capabilities:  []grant.GRPCCapability{grpcCap},
			}
			grpcDigest, err := grant.GRPCCapabilityCatalogDigest(p.id, grpcStage)
			if err != nil {
				t.Fatalf("%s grpc digest: %v", p.id, err)
			}
			grpcStage.CatalogDigest = grpcDigest
			grpcCapsJSON, err := json.Marshal(grpcStage.Capabilities)
			if err != nil {
				t.Fatal(err)
			}
			grpcPayload, err := json.Marshal(map[string]any{
				"generation":    1,
				"catalogDigest": grpcDigest,
				"activatedAt":   nowRFC,
				"canonicalJson": string(grpcCapsJSON),
			})
			if err != nil {
				t.Fatal(err)
			}
			st.grpcCatalog = grpcStage
			st.grpcPayload = string(grpcPayload)
		}

		states[p.id] = st
		byToken[p.token] = p
	}

	// 3. Single voter FeedHandler serving all 10 provider partitions with strict token isolation.
	feedStore := partition.NewFeedStore(partition.FeedConfig{})
	buildSnapshot := func(p fakeProviderSpec) partition.Snapshot {
		mu.Lock()
		defer mu.Unlock()
		st := states[p.id]
		rows := [][]any{
			{p.id, "provider:" + p.id, "provider_status", "", "normalized_v2", "", nil, "", "", "", int64(1), nil, nil, fmt.Sprintf(`{"revision":"%d","name":%q}`, st.slot, p.id)},
			{p.id, "ident:" + extSub, "user_identity", "", "", extSub, nil, "", "", "", int64(1), nil, nil, `{"userId":"` + userID + `","active":true}`},
			{p.id, "member:" + p.orgID + ":" + userID, "org_membership", p.orgID, "", userID, nil, "", "", "", int64(1), nil, nil, `{"membershipRole":"member"}`},
			{p.id, "http_cap_active:" + p.id, "http_capability_active", "", "", "", nil, "", "", "", int64(1), nil, nil, st.httpPayload},
			{p.id, "pep:" + p.pepID, "pep_client", "", "service", p.pepID, nil, "", "", "", int64(1), nil, future, `{"pepClientId":"` + p.pepID + `","authorizationMode":"user","lifecycle":"active","policyRevision":1}`},
		}
		if st.orgActive {
			rows = append(rows, []any{p.id, "org:" + p.orgID, "org_status", p.orgID, "", "", nil, "", "", "", int64(1), nil, nil, nil})
		}
		if p.useGroup {
			rows = append(rows, []any{p.id, "gmember:" + p.orgID + ":" + p.groupID + ":" + userID, "group_membership", p.orgID, p.groupID, userID, nil, "", "", "", int64(1), nil, nil, nil})
		}
		if p.hasGRPC {
			rows = append(rows, []any{p.id, "grpc_cap_active:" + p.id, "grpc_capability_active", "", "", "", nil, "", "", "", int64(1), nil, nil, st.grpcPayload})
		}
		if st.bindingActive {
			subjType, subjID := "user", userID
			if p.useGroup {
				subjType, subjID = "group", p.groupID
			}
			rows = append(rows, []any{p.id, "grant:" + p.id + ":1", "role_binding", p.orgID, subjType, subjID, "role-1", "", p.resType, p.resID, int64(1), nil, future, `{"roleId":"role-` + p.id + `"}`})
			rows = append(rows, []any{p.id, "edge-1", "role_action", "", "", "", "role-1", p.httpAction, "", "", int64(1), nil, nil, nil})
			if p.hasGRPC && p.grpcAction != p.httpAction {
				rows = append(rows, []any{p.id, "grant:" + p.id + ":grpc", "role_binding", p.orgID, subjType, subjID, "role-2", "", p.resType, p.resID, int64(1), nil, future, `{"roleId":"role-` + p.id + `-grpc"}`})
				rows = append(rows, []any{p.id, "edge-2", "role_action", "", "", "", "role-2", p.grpcAction, "", "", int64(1), nil, nil, nil})
			}
		}
		return partition.Snapshot{
			SourceID:  st.scope.SourceID,
			Partition: p.id,
			Table:     grant.AuthzProjectionTable,
			Slot:      st.slot,
			Columns:   cols,
			Rows:      rows,
		}
	}

	resolver := func(r *http.Request) (partition.ResolvedSource, error) {
		authVals := r.Header.Values("Authorization")
		if len(authVals) != 1 || !strings.HasPrefix(authVals[0], "Bearer ") {
			return partition.ResolvedSource{}, &partition.HTTPError{Code: http.StatusUnauthorized}
		}
		tok := strings.TrimPrefix(authVals[0], "Bearer ")
		p, ok := byToken[tok]
		if !ok {
			return partition.ResolvedSource{}, &partition.HTTPError{Code: http.StatusUnauthorized}
		}
		if reqPart := r.URL.Query().Get("partition"); reqPart != "" && reqPart != p.id {
			return partition.ResolvedSource{}, &partition.HTTPError{Code: http.StatusForbidden}
		}
		mu.Lock()
		scope := states[p.id].scope
		mu.Unlock()
		return partition.ResolvedSource{
			Scope: scope,
			Key:   tok,
			Source: func(ctx context.Context) (partition.Snapshot, error) {
				return buildSnapshot(p), nil
			},
		}, nil
	}
	var disconnected atomic.Bool
	var voterCalls atomic.Int32
	feed := partition.FeedHandler(resolver, feedStore)
	voterFeedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if disconnected.Load() {
			voterCalls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		ctx := partition.WithLimits(r.Context(), partition.Limits{MaxRows: 70000, MaxBytes: 64 << 20, PageRows: 4096, PageBytes: 16 << 20})
		feed.ServeHTTP(w, r.WithContext(ctx))
	}))
	defer voterFeedSrv.Close()

	// Verify voter feed auth & cross-provider ?partition= isolation.
	resp, err := http.Get(voterFeedSrv.URL + "/partition")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing feed token, got %d", resp.StatusCode)
	}
	crossReq, err := http.NewRequest(http.MethodGet, voterFeedSrv.URL+"/partition?partition=orders", nil)
	if err != nil {
		t.Fatal(err)
	}
	crossReq.Header.Set("Authorization", "Bearer "+providers[0].token)
	resp, err = http.DefaultClient.Do(crossReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-provider ?partition=orders, got %d", resp.StatusCode)
	}

	// 4. Start 10 real PartitionLearner + PartitionPDP + HTTP mux instances.
	refreshCtx, stopRefresh := context.WithCancel(ctx)
	defer stopRefresh()
	// Register cancel+wg.Wait BEFORE defer l.Close() so goroutines always exit before close.
	type learnerNode struct {
		spec    fakeProviderSpec
		learner *grant.PartitionLearner
		pdp     *grant.PartitionPDP
		mux     http.Handler
	}
	verifier := grant.NewJWKSVerifier(grant.JWTConfig{
		JWKSURL:  jwksSrv.URL,
		Issuer:   issuer,
		Audience: audience,
	}, jwksSrv.Client())
	var (
		wg           sync.WaitGroup
		learners     []*grant.PartitionLearner
		filesDataDir = providers[len(providers)-1].dataDir
	)
	defer func() {
		cancel()
		stopRefresh()
		wg.Wait()
		for _, l := range learners {
			if err := l.Close(); err != nil {
				t.Errorf("close learner %s: %v", l.ProviderID(), err)
			}
		}
		if rem, err := filepath.Glob(filepath.Join(filesDataDir, "partition-view-*.db*")); err != nil || len(rem) != 0 {
			t.Errorf("expected files DataDir cleaned up after Close, got %v (err=%v)", rem, err)
		}
	}()

	nodes := make(map[string]*learnerNode, len(providers))
	for _, p := range providers {
		l, err := grant.OpenPartitionLearner(grant.PartitionLearnerConfig{
			Endpoint:        voterFeedSrv.URL + "/partition",
			Token:           p.token,
			ProviderID:      p.id,
			RefreshInterval: 5 * time.Second, // longer than NotifyHint wakeup budget (1s)
			LongPollWait:    3 * time.Second,
			DataDir:         p.dataDir,
		})
		if err != nil {
			t.Fatalf("%s OpenPartitionLearner: %v", p.id, err)
		}
		learners = append(learners, l)

		if err := l.Sync(ctx); err != nil {
			t.Fatalf("%s initial Sync: %v", p.id, err)
		}
		wg.Add(1)
		go func(ln *grant.PartitionLearner) {
			defer wg.Done()
			if err := ln.RunRefresh(refreshCtx, 5*time.Second); err != nil && refreshCtx.Err() == nil {
				t.Errorf("%s unexpected RunRefresh exit: %v", ln.ProviderID(), err)
			}
		}(l)

		pdp, err := grant.NewPartitionPDP(l, verifier, grant.PartitionPDPConfig{
			PEPClientID:  p.pepID,
			MaxStaleness: 15 * time.Second,
		})
		if err != nil {
			t.Fatalf("%s NewPartitionPDP: %v", p.id, err)
		}
		mux := newPartitionLearnerMux(p.id, l, 15*time.Second, appKey, p.pepID)
		nodes[p.id] = &learnerNode{spec: p, learner: l, pdp: pdp, mux: mux}
	}

	// Give background RunRefresh goroutines a moment to park in long-poll wait.
	time.Sleep(50 * time.Millisecond)

	getCatalog := func(providerID string) (grant.StageHttpCapabilityGeneration, grant.StageGRPCCapabilityGeneration) {
		mu.Lock()
		defer mu.Unlock()
		st := states[providerID]
		return st.httpCatalog, st.grpcCatalog
	}

	decideHTTPWithToken := func(node *learnerNode, bearer, digest, method, path, resType, resID, reqBinding string) (grant.HttpCapabilityDecision, error) {
		p := node.spec
		httpCat, _ := getCatalog(p.id)
		capDef := httpCat.Capabilities[0]
		return node.pdp.DecideHttpCapability(ctx, bearer, p.orgID, grant.HttpCapabilityDecisionInput{
			WireVersion:              2,
			ProviderID:               p.id,
			PEPClientID:              p.pepID,
			PEPPolicyRevision:        1,
			CatalogGeneration:        1,
			CatalogDigest:            httpCat.CatalogDigest,
			CapabilityID:             capDef.CapabilityID,
			CapabilityVersion:        1,
			ContractDigest:           capDef.ContractDigest,
			Method:                   method,
			CanonicalPath:            path,
			CanonicalQueryDigest:     sha256Hex(""),
			ForwardedHeaderDigest:    sha256Hex(""),
			BodyDigest:               sha256Hex(""),
			BodyLength:               0,
			ResourceEvidence:         grant.HttpCapabilityResourceEvidence{Kind: "constant", CanonicalValue: resID},
			ResourceType:             resType,
			ResourceID:               resID,
			ProviderCredentialDigest: digest,
			RequestBinding:           reqBinding,
		})
	}

	decideGRPC := func(node *learnerNode, reqBinding string) (grant.GRPCCapabilityDecision, error) {
		p := node.spec
		_, grpcCat := getCatalog(p.id)
		gCap := grpcCat.Capabilities[0]
		return node.pdp.DecideGRPCCapability(ctx, authHeader, p.orgID, grant.GRPCCapabilityDecisionInput{
			WireVersion:              1,
			ProviderID:               p.id,
			PEPClientID:              p.pepID,
			PEPPolicyRevision:        1,
			CatalogGeneration:        1,
			CatalogDigest:            grpcCat.CatalogDigest,
			CapabilityID:             gCap.CapabilityID,
			CapabilityVersion:        1,
			ContractDigest:           gCap.ContractDigest,
			FullMethod:               gCap.FullMethod,
			DescriptorDigest:         gCap.DescriptorDigest,
			RPCKind:                  "unary",
			ResourceType:             gCap.ResourceType,
			ResourceID:               gCap.ResourceID,
			MessageDigest:            sha256Hex(""),
			MessageLength:            0,
			ForwardedMetadataDigest:  sha256Hex(""),
			ProviderCredentialDigest: credDigest,
			RequestBinding:           reqBinding,
		})
	}

	// 5. Verify HTTP catalogs, HTTP decisions, gRPC decisions, JWT rejection, and cross-provider isolation across all 10.
	for i, p := range providers {
		node := nodes[p.id]
		if !node.learner.IsFresh(15 * time.Second) {
			t.Fatalf("%s learner not fresh", p.id)
		}

		// HTTP catalog check.
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v2/http-capabilities/catalog/"+p.id, nil)
		req.Header.Set("X-Grant-App-Auth-Key", appKey)
		node.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s catalog status=%d body=%s", p.id, rec.Code, rec.Body.String())
		}
		var cat grant.ActiveHttpCapabilityCatalog
		if err := json.Unmarshal(rec.Body.Bytes(), &cat); err != nil {
			t.Fatalf("%s decode catalog: %v", p.id, err)
		}
		if cat.ProviderID != p.id || cat.PepClientID != p.pepID || cat.AuthorizationMode != "user" || cat.PEPPolicyRevision != 1 {
			t.Fatalf("%s unexpected catalog: %+v", p.id, cat)
		}

		// Cross-provider catalog check must 403.
		other := providers[(i+1)%len(providers)]
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/api/v2/http-capabilities/catalog/"+other.id, nil)
		req.Header.Set("X-Grant-App-Auth-Key", appKey)
		node.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s served other provider %s catalog: %d", p.id, other.id, rec.Code)
		}

		// Authorized HTTP decision — assert full metadata.
		dec, err := decideHTTPWithToken(node, authHeader, credDigest, p.httpMethod, p.httpPath, p.resType, p.resID, fmt.Sprintf("bind-http-%02d-abcdefghij", i))
		if err != nil {
			t.Fatalf("%s DecideHttpCapability err: %v", p.id, err)
		}
		if !dec.Allowed || dec.Reason != "granted" || dec.ActionID != p.httpAction || dec.PrincipalDigest == "" || dec.IssuedAt == "" || dec.ExpiresAt == "" {
			t.Fatalf("%s unexpected HTTP allow decision: %+v", p.id, dec)
		}

		// Unauthorized resource must fail closed with HTTP 403 specifically.
		_, err = decideHTTPWithToken(node, authHeader, credDigest, p.httpMethod, p.httpPath, p.resType, "other-resource", fmt.Sprintf("bind-deny-%02d-abcdefghij", i))
		if err == nil || grant.ErrorStatus(err) != http.StatusForbidden {
			t.Fatalf("%s expected 403 for wrong resource, got err=%v (status=%d)", p.id, err, grant.ErrorStatus(err))
		}

		// gRPC decision (for gRPC-enabled providers) — assert full metadata.
		if p.hasGRPC {
			gDec, err := decideGRPC(node, fmt.Sprintf("bind-grpc-%02d-abcdefghij", i))
			if err != nil {
				t.Fatalf("%s DecideGRPCCapability err: %v", p.id, err)
			}
			if !gDec.Allowed || gDec.Reason != "granted" || gDec.ActionID != p.grpcAction || gDec.OrganizationID != p.orgID || gDec.PrincipalDigest == "" || gDec.IssuedAt == "" || gDec.ExpiresAt == "" {
				t.Fatalf("%s unexpected gRPC allow decision: %+v", p.id, gDec)
			}
		}
	}

	// Negative JWT checks (expired and wrong-audience) must fail with 401.
	for name, badTok := range map[string]string{
		"expired":        signToken(extSub, issuer, audience, time.Now().Add(-time.Minute)),
		"wrong_audience": signToken(extSub, issuer, "other-aud", time.Now().Add(time.Hour)),
		"wrong_issuer":   signToken(extSub, "https://other.idp", audience, time.Now().Add(time.Hour)),
	} {
		hdr := "Bearer " + badTok
		_, err := decideHTTPWithToken(nodes["billing"], hdr, grant.CredentialDigest(hdr), "POST", "/v1/invoices", "invoice", "inv-1", "bind-bad-jwt-00000001abcd")
		if err == nil || grant.ErrorStatus(err) != http.StatusUnauthorized {
			t.Fatalf("%s JWT expected 401, got err=%v (status=%d)", name, err, grant.ErrorStatus(err))
		}
	}

	// gRPC negative tests: wrong ResourceID, bad JWT (401), and cross-provider replay (403).
	_, billingGRPCCat := getCatalog("billing")
	billingGCap := billingGRPCCat.Capabilities[0]
	_, err = nodes["billing"].pdp.DecideGRPCCapability(ctx, authHeader, "org-1", grant.GRPCCapabilityDecisionInput{
		WireVersion:              1,
		ProviderID:               "billing",
		PEPClientID:              "pep-billing",
		PEPPolicyRevision:        1,
		CatalogGeneration:        1,
		CatalogDigest:            billingGRPCCat.CatalogDigest,
		CapabilityID:             billingGCap.CapabilityID,
		CapabilityVersion:        1,
		ContractDigest:           billingGCap.ContractDigest,
		FullMethod:               billingGCap.FullMethod,
		DescriptorDigest:         billingGCap.DescriptorDigest,
		RPCKind:                  "unary",
		ResourceType:             billingGCap.ResourceType,
		ResourceID:               "wrong-invoice",
		MessageDigest:            sha256Hex(""),
		MessageLength:            0,
		ForwardedMetadataDigest:  sha256Hex(""),
		ProviderCredentialDigest: credDigest,
		RequestBinding:           "bind-grpc-wrong-res-abcd",
	})
	if err == nil || grant.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("expected gRPC 403 for wrong resource, got err=%v (status=%d)", err, grant.ErrorStatus(err))
	}
	expiredHdr := "Bearer " + signToken(extSub, issuer, audience, time.Now().Add(-time.Minute))
	_, err = nodes["billing"].pdp.DecideGRPCCapability(ctx, expiredHdr, "org-1", grant.GRPCCapabilityDecisionInput{
		WireVersion:              1,
		ProviderID:               "billing",
		PEPClientID:              "pep-billing",
		PEPPolicyRevision:        1,
		CatalogGeneration:        1,
		CatalogDigest:            billingGRPCCat.CatalogDigest,
		CapabilityID:             billingGCap.CapabilityID,
		CapabilityVersion:        1,
		ContractDigest:           billingGCap.ContractDigest,
		FullMethod:               billingGCap.FullMethod,
		DescriptorDigest:         billingGCap.DescriptorDigest,
		RPCKind:                  "unary",
		ResourceType:             billingGCap.ResourceType,
		ResourceID:               billingGCap.ResourceID,
		MessageDigest:            sha256Hex(""),
		MessageLength:            0,
		ForwardedMetadataDigest:  sha256Hex(""),
		ProviderCredentialDigest: grant.CredentialDigest(expiredHdr),
		RequestBinding:           "bind-grpc-bad-jwt-abcdef",
	})
	if err == nil || grant.ErrorStatus(err) != http.StatusUnauthorized {
		t.Fatalf("expected gRPC 401 for expired JWT, got err=%v (status=%d)", err, grant.ErrorStatus(err))
	}
	_, err = nodes["analytics"].pdp.DecideGRPCCapability(ctx, authHeader, "org-1", grant.GRPCCapabilityDecisionInput{
		WireVersion:              1,
		ProviderID:               "billing",
		PEPClientID:              "pep-billing",
		PEPPolicyRevision:        1,
		CatalogGeneration:        1,
		CatalogDigest:            billingGRPCCat.CatalogDigest,
		CapabilityID:             billingGCap.CapabilityID,
		CapabilityVersion:        1,
		ContractDigest:           billingGCap.ContractDigest,
		FullMethod:               billingGCap.FullMethod,
		DescriptorDigest:         billingGCap.DescriptorDigest,
		RPCKind:                  "unary",
		ResourceType:             billingGCap.ResourceType,
		ResourceID:               billingGCap.ResourceID,
		MessageDigest:            sha256Hex(""),
		MessageLength:            0,
		ForwardedMetadataDigest:  sha256Hex(""),
		ProviderCredentialDigest: credDigest,
		RequestBinding:           "bind-grpc-xprov-abcdef01",
	})
	if err == nil || grant.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("expected gRPC 403 on cross-provider replay, got err=%v (status=%d)", err, grant.ErrorStatus(err))
	}

	// Cross-provider DecideHttpCapability replay (billing catalog/provider sent to orders PDP) must fail closed.
	billingHTTPCat, _ := getCatalog("billing")
	billingCap := billingHTTPCat.Capabilities[0]
	_, err = nodes["orders"].pdp.DecideHttpCapability(ctx, authHeader, "org-1", grant.HttpCapabilityDecisionInput{
		WireVersion:              2,
		ProviderID:               "billing",
		PEPClientID:              "pep-billing",
		PEPPolicyRevision:        1,
		CatalogGeneration:        1,
		CatalogDigest:            billingHTTPCat.CatalogDigest,
		CapabilityID:             billingCap.CapabilityID,
		CapabilityVersion:        1,
		ContractDigest:           billingCap.ContractDigest,
		Method:                   billingCap.Method,
		CanonicalPath:            billingCap.PathTemplate,
		CanonicalQueryDigest:     sha256Hex(""),
		ForwardedHeaderDigest:    sha256Hex(""),
		BodyDigest:               sha256Hex(""),
		BodyLength:               0,
		ResourceEvidence:         grant.HttpCapabilityResourceEvidence{Kind: "constant", CanonicalValue: "inv-1"},
		ResourceType:             "invoice",
		ResourceID:               "inv-1",
		ProviderCredentialDigest: credDigest,
		RequestBinding:           "bind-xprov-replay-0001abcd",
	})
	if err == nil || grant.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-provider DecideHttpCapability replay, got err=%v (status=%d)", err, grant.ErrorStatus(err))
	}

	// 6. Live revocation via NotifyHint on "orders" (group-based) — MUST wake up well below 5s RefreshInterval!
	revokeStart := time.Now()
	mu.Lock()
	states["orders"].slot++
	states["orders"].bindingActive = false
	ordersScope := states["orders"].scope
	ordersSlot := states["orders"].slot
	mu.Unlock()
	feedStore.NotifyHint(ordersScope, ordersSlot)

	deadline := time.Now().Add(1 * time.Second)
	var ordersRevokedAt time.Duration
	ordersAllows := 0
	for {
		installed := nodes["orders"].learner.Status().AppliedSlot >= ordersSlot
		dec, err := decideHTTPWithToken(nodes["orders"], authHeader, credDigest, "GET", "/v1/orders/ord-42", "order", "ord-42", "bind-orders-revoked-0001")
		if err != nil && grant.ErrorStatus(err) == 503 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatalf("orders revoke expected allowed=false (no_matching_binding), got err=%v", err)
		}
		if !dec.Allowed {
			if dec.Reason != "no_matching_binding" {
				t.Fatalf("expected Reason=no_matching_binding, got %q", dec.Reason)
			}
			ordersRevokedAt = time.Since(revokeStart)
			break
		}
		if installed || time.Now().After(deadline) {
			t.Fatal("orders allowed after installation or convergence bound")
		}
		ordersAllows++
		time.Sleep(5 * time.Millisecond)
	}

	// 7. Live org deactivation on "billing" (org-1) — both HTTP and gRPC MUST deny with 403 well below 5s RefreshInterval!
	deactivateStart := time.Now()
	mu.Lock()
	states["billing"].slot++
	states["billing"].orgActive = false
	billingScope := states["billing"].scope
	billingSlot := states["billing"].slot
	mu.Unlock()
	feedStore.NotifyHint(billingScope, billingSlot)

	deadline = time.Now().Add(1 * time.Second)
	var billingDeactivatedAt time.Duration
	billingAllows := 0
	for {
		installed := nodes["billing"].learner.Status().AppliedSlot >= billingSlot
		_, err := decideHTTPWithToken(nodes["billing"], authHeader, credDigest, "POST", "/v1/invoices", "invoice", "inv-1", "bind-billing-deact-0001")
		if err != nil && grant.ErrorStatus(err) == 503 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if err != nil {
			if grant.ErrorStatus(err) != http.StatusForbidden {
				t.Fatalf("billing org deactivation expected 403, got err=%v (status=%d)", err, grant.ErrorStatus(err))
			}
			billingDeactivatedAt = time.Since(deactivateStart)
			break
		}
		if installed || time.Now().After(deadline) {
			t.Fatal("billing allowed after installation or convergence bound")
		}
		billingAllows++
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := decideGRPC(nodes["billing"], "bind-billing-grpc-deny-1ab"); err == nil || grant.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("expected gRPC 403 after billing org deactivation, got err=%v (status=%d)", err, grant.ErrorStatus(err))
	}

	t.Logf("pre-install post-change allows: orders=%d billing=%d", ordersAllows, billingAllows)
	// Drain all refresh loops before making the authority unreachable.
	stopRefresh()
	wg.Wait()
	disconnected.Store(true)
	for _, path := range []string{"/api/v2/http-capabilities/catalog/files", "/partition/check"} {
		method := http.MethodGet
		if path == "/partition/check" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, path, strings.NewReader(`{"organizationId":"org-1","subjectType":"user","subjectId":"user-alice","actionId":"files.object.write","resourceType":"object","resourceId":"obj-a","consistency":"local"}`))
		req.Header.Set("X-Grant-App-Auth-Key", appKey)
		rec := httptest.NewRecorder()
		nodes["files"].mux.ServeHTTP(rec, req)
		if rec.Code != 200 || method == http.MethodPost && !strings.Contains(rec.Body.String(), `"allowed":true`) {
			t.Fatalf("disconnected %s: %d", path, rec.Code)
		}
	}
	if dec, err := decideHTTPWithToken(nodes["orders"], authHeader, credDigest, "GET", "/v1/orders/ord-42", "order", "ord-42", "bind-orders-recheck-0001"); err != nil || dec.Allowed {
		t.Fatal("orders denial regressed after disconnect")
	}
	if _, err := decideGRPC(nodes["billing"], "bind-billing-grpc-deny-2ab"); err == nil || grant.ErrorStatus(err) != http.StatusForbidden {
		t.Fatal("billing denial regressed after disconnect")
	}
	// Verify all unaffected 8 providers remain allowed.
	for i, p := range providers {
		if p.id == "orders" || p.id == "billing" {
			continue
		}
		dec, err := decideHTTPWithToken(nodes[p.id], authHeader, credDigest, p.httpMethod, p.httpPath, p.resType, p.resID, fmt.Sprintf("bind-still-%02d-abcdefghij", i))
		if err != nil || !dec.Allowed {
			t.Fatalf("unaffected provider %s changed unexpectedly: allowed=%v err=%v reason=%s", p.id, dec.Allowed, err, dec.Reason)
		}
	}

	// 8. Verify UserBatchCheck on "files" with mixed allow/deny items and exact Reasons.
	batch, err := nodes["files"].pdp.UserBatchCheck(ctx, authHeader, "org-1", "files", []grant.ApplicationAuthorizationCheck{
		{Action: "files.object.write", Resource: grant.AuthorizationResource{ProviderID: "files", ResourceType: "object", ID: "obj-a"}},
		{Action: "files.object.write", Resource: grant.AuthorizationResource{ProviderID: "files", ResourceType: "object", ID: "obj-b"}},
	})
	if err != nil {
		t.Fatalf("files UserBatchCheck err: %v", err)
	}
	if len(batch.Results) != 2 || !batch.Results[0].Allowed || batch.Results[0].Reason != "granted" || batch.Results[1].Allowed || batch.Results[1].Reason != "no_matching_binding" {
		t.Fatalf("unexpected files batch results: %+v", batch.Results)
	}

	t.Run("BatchCheckProviderUser15x500", func(t *testing.T) { checkDisconnectedBatch(t, nodes["files"].pdp, appKey, authHeader) })
	// UserBatchCheck negative checks: expired JWT (401) and cross-provider item rejected.
	if _, err := nodes["files"].pdp.UserBatchCheck(ctx, expiredHdr, "org-1", "files", []grant.ApplicationAuthorizationCheck{
		{Action: "files.object.write", Resource: grant.AuthorizationResource{ProviderID: "files", ResourceType: "object", ID: "obj-a"}},
	}); err == nil || grant.ErrorStatus(err) != http.StatusUnauthorized {
		t.Fatalf("expected UserBatchCheck 401 for expired JWT, got err=%v (status=%d)", err, grant.ErrorStatus(err))
	}
	if _, err := nodes["files"].pdp.UserBatchCheck(ctx, authHeader, "org-1", "billing", []grant.ApplicationAuthorizationCheck{
		{Action: "billing.invoice.write", Resource: grant.AuthorizationResource{ProviderID: "billing", ResourceType: "invoice", ID: "inv-1"}},
	}); err == nil || grant.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("expected UserBatchCheck 403 for cross-provider request, got err=%v (status=%d)", err, grant.ErrorStatus(err))
	}

	// Verify file-backed SQLite actually wrote view files for "files" provider after queries.
	dbFiles, err := filepath.Glob(filepath.Join(nodes["files"].spec.dataDir, "partition-view-*.db*"))
	if err != nil || len(dbFiles) == 0 {
		t.Fatalf("expected file-backed view DB for files provider, got %v (err=%v)", dbFiles, err)
	}

	if n := voterCalls.Load(); n != 0 {
		t.Fatalf("disconnected decisions made %d voter calls", n)
	}
	t.Logf("10-provider E2E passed (RefreshInterval=5s): orders revoke wakeup=%v, billing org deactivate wakeup=%v", ordersRevokedAt, billingDeactivatedAt)
}
