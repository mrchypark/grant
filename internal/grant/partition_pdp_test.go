package grant

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

func TestPartitionPDPUserModeEndToEnd(t *testing.T) {
	const (
		token      = "partition-pdp-token-0123456789abcdef"
		providerID = "provider-a"
		pepID      = "exposure-pep"
		orgID      = "org-1"
		extSub     = "ext-user-1"
		userID     = "local-user-1"
		actionID   = "provider-a.item.read"
		resType    = "item"
		resID      = "allowed"
		issuer     = "https://goauthy.example.test"
		audience   = "grant"
		kid        = "ed-pdp-1"
	)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP", "use": "sig", "alg": "EdDSA", "kid": kid, "crv": "Ed25519",
				"x": base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
	defer jwksSrv.Close()

	signToken := func(sub string) string {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT","kid":"` + kid + `"}`))
		payload, _ := json.Marshal(map[string]any{
			"iss": issuer, "aud": audience, "sub": sub, "azp": "web-app",
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		si := hdr + "." + base64.RawURLEncoding.EncodeToString(payload)
		sig := ed25519.Sign(priv, []byte(si))
		return si + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	grpcCap := GRPCCapability{
		CapabilityID: "item-read-grpc", Version: 1, Enabled: true, FullMethod: "/items.Service/Get",
		DescriptorDigest: sha256Text("desc"), ActionID: actionID, ResourceType: resType, ResourceID: resID, MaxMessageBytes: 1024,
	}
	grpcCap.ContractDigest, err = GRPCCapabilityContractDigest(grpcCap)
	if err != nil {
		t.Fatal(err)
	}
	grpcStage := StageGRPCCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []GRPCCapability{grpcCap}}
	grpcStage.CatalogDigest, err = GRPCCapabilityCatalogDigest(providerID, grpcStage)
	if err != nil {
		t.Fatal(err)
	}
	grpcCapJSON, err := json.Marshal(grpcStage.Capabilities)
	if err != nil {
		t.Fatal(err)
	}
	grpcCatalogPayload, _ := json.Marshal(map[string]any{
		"generation": 1, "catalogDigest": grpcStage.CatalogDigest, "activatedAt": time.Now().UTC().Format(time.RFC3339Nano),
		"canonicalJson": string(grpcCapJSON),
	})

	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id", "allow", "valid_from", "valid_until", "payload_json"}
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	source := func(ctx context.Context) (partition.Snapshot, error) {
		return partition.Snapshot{
			SourceID: "src-pdp-1", Partition: providerID, Table: AuthzProjectionTable, Slot: 42, Columns: cols,
			Rows: [][]any{
				{providerID, "provider:" + providerID, "provider_status", "", "normalized_v2", "", nil, "", "", "", int64(1), nil, nil, `{"revision":"fixture","name":"Provider A"}`},
				{providerID, "ident:" + extSub, "user_identity", "", "", extSub, nil, "", "", "", int64(1), nil, nil, `{"userId":"` + userID + `","active":true}`},
				{providerID, "org:" + orgID, "org_status", orgID, "", "", nil, "", "", "", int64(1), nil, nil, nil},
				{providerID, "member:" + orgID + ":" + userID, "org_membership", orgID, "", userID, nil, "", "", "", int64(1), nil, nil, `{"membershipRole":"member"}`},
				{providerID, "gmember:" + orgID + ":grp-1:" + userID, "group_membership", orgID, "grp-1", userID, nil, "", "", "", int64(1), nil, nil, nil},
				{providerID, "grant:g1", "role_binding", orgID, "group", "grp-1", "r1", "", resType, resID, int64(1), nil, future, `{"roleId":"r1"}`},
				{providerID, "ra:1", "role_action", "", "", "", "r1", actionID, "", "", int64(1), nil, nil, nil},
				{providerID, "grant:g2-expired", "role_binding", orgID, "user", userID, "r2", "", resType, "expired-item", int64(1), nil, past, `{"roleId":"r1"}`},
				{providerID, "ra:2", "role_action", "", "", "", "r2", actionID, "", "", int64(1), nil, nil, nil},
				{providerID, "grpc_cap_active:" + providerID, "grpc_capability_active", "", "", "", nil, "", "", "", int64(1), nil, nil, string(grpcCatalogPayload)},
				{providerID, "pep:" + pepID, "pep_client", "", "service", pepID, nil, "", "", "", int64(1), nil, future, `{"pepClientId":"` + pepID + `","authorizationMode":"user","lifecycle":"active","policyRevision":1}`},
			},
		}, nil
	}
	var feeds atomic.Int32
	feed := partition.SnapshotHandler(token, source)
	partSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feeds.Add(1)
		feed.ServeHTTP(w, r.WithContext(partitionContext(r.Context())))
	}))
	defer partSrv.Close()

	learner, err := OpenPartitionLearner(PartitionLearnerConfig{Endpoint: partSrv.URL + "/partition", Token: token, ProviderID: providerID})
	if err != nil {
		t.Fatal(err)
	}
	defer learner.Close()
	if err := learner.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	verifier := NewJWKSVerifier(JWTConfig{JWKSURL: jwksSrv.URL, Issuer: issuer, Audience: audience}, jwksSrv.Client())
	pdp, err := NewPartitionPDP(learner, verifier, PartitionPDPConfig{PEPClientID: pepID, MaxStaleness: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	bearer := "Bearer " + signToken(extSub)
	empty := sha256Text("")
	decision, err := pdp.DecideGRPCCapability(context.Background(), bearer, orgID, GRPCCapabilityDecisionInput{
		WireVersion: 1, PEPPolicyRevision: 1, ProviderID: providerID, PEPClientID: pepID,
		CatalogGeneration: 1, CatalogDigest: grpcStage.CatalogDigest,
		CapabilityID: grpcCap.CapabilityID, CapabilityVersion: grpcCap.Version, ContractDigest: grpcCap.ContractDigest,
		FullMethod: grpcCap.FullMethod, DescriptorDigest: grpcCap.DescriptorDigest, RPCKind: "unary",
		ResourceType: resType, ResourceID: resID, MessageDigest: empty, ForwardedMetadataDigest: empty,
		ProviderCredentialDigest: CredentialDigest(bearer), RequestBinding: "abcdefghijklmnopqrstuv",
	})
	if err != nil || !decision.Allowed || decision.ProviderCredential.Subject != extSub || decision.ProviderCredential.Audience != audience {
		t.Fatalf("expected allowed group-based gRPC decision: %+v err=%v", decision, err)
	}

	batch, err := pdp.UserBatchCheck(context.Background(), bearer, orgID, providerID, []ApplicationAuthorizationCheck{
		{Action: actionID, Resource: AuthorizationResource{ProviderID: providerID, ResourceType: resType, ID: resID}},
		{Action: actionID, Resource: AuthorizationResource{ProviderID: providerID, ResourceType: resType, ID: "expired-item"}},
		{Action: actionID, Resource: AuthorizationResource{ProviderID: providerID, ResourceType: resType, ID: "denied-item"}},
	})
	if err != nil || len(batch.Results) != 3 || !batch.Results[0].Allowed || batch.Results[1].Allowed || batch.Results[2].Allowed {
		t.Fatalf("unexpected batch results: %+v err=%v", batch, err)
	}

	grpcCat, err := pdp.ActiveGRPCCapabilityCatalog(context.Background(), providerID)
	if err != nil || grpcCat.AuthorizationMode != "user" || grpcCat.IssuedAt == "" || grpcCat.ExpiresAt == "" {
		t.Fatalf("expected ActiveGRPCCapabilityCatalog with AuthorizationMode/IssuedAt/ExpiresAt: %+v err=%v", grpcCat, err)
	}

	if _, err := pdp.DecideHttpCapability(context.Background(), bearer, orgID, HttpCapabilityDecisionInput{WireVersion: 1, ProviderID: providerID}); ErrorStatus(err) != 400 {
		t.Fatalf("expected 400 for unsupported wire version, got %v", err)
	}
	if _, err := pdp.ActiveGRPCCapabilityCatalog(context.Background(), "other-provider"); ErrorStatus(err) != 403 {
		t.Fatalf("expected 403 for provider mismatch, got %v", err)
	}
	stalePDP, err := NewPartitionPDP(learner, verifier, PartitionPDPConfig{PEPClientID: pepID, MaxStaleness: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	if _, err := stalePDP.ActiveGRPCCapabilityCatalog(context.Background(), providerID); ErrorStatus(err) != 503 {
		t.Fatalf("expected 503 for stale projection, got %v", err)
	}
	mgmtLearner := &PartitionLearner{providerID: "grant-management"}
	if _, err := NewPartitionPDP(mgmtLearner, verifier, PartitionPDPConfig{PEPClientID: pepID}); err == nil {
		t.Fatal("expected NewPartitionPDP to reject grant-management provider")
	}
	t.Run("15 parallel batches of 500 use zero voter calls", func(t *testing.T) {
		checks := make([]ApplicationAuthorizationCheck, 500)
		for i := range checks {
			id := fmt.Sprintf("missing-%d", i)
			if i == 0 {
				id = resID
			}
			checks[i] = ApplicationAuthorizationCheck{Action: actionID, Resource: AuthorizationResource{ProviderID: providerID, ResourceType: resType, ID: id}}
		}
		var wg sync.WaitGroup
		for range 15 {
			wg.Go(func() {
				got, err := pdp.UserBatchCheck(t.Context(), bearer, orgID, providerID, checks)
				if err != nil || len(got.Results) != len(checks) {
					t.Errorf("batch results=%d err=%v", len(got.Results), err)
					return
				}
				for i, d := range got.Results {
					if d.Allowed != (i == 0) {
						t.Errorf("incorrect decision %d", i)
						return
					}
				}
			})
		}
		wg.Wait()
		if feeds.Load() != 1 {
			t.Fatalf("expected only the initial sync, got %d requests", feeds.Load())
		}
	})
}

// Match the voter HTTP limits so the fixture and learner negotiate the same paging format.
func newPartitionTestServer(handler http.Handler) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := partitionContext(r.Context())
		handler.ServeHTTP(w, r.WithContext(ctx))
	}))
}
