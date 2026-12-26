package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/grant/internal/grant"
)

func TestAuditReceiptReadEndpointsHTTP(t *testing.T) {
	s := managementTestServer(t)

	// Non-master calls must be rejected (403 on management route, 401 on master-key-only /ops route).
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations", "", "owner", false, 403)
	lifecycleCall(t, s, "GET", "/ops/providers/receipt-svc/enforcers/pep-1/receipts", "", "owner", false, 401)

	// Missing provider / PEP returns 404.
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/missing/http-capability-activations", "", "", true, 404)
	lifecycleCall(t, s, "GET", "/ops/providers/missing/enforcers/pep-1/receipts", "", "", true, 404)

	// Create provider and action.
	lifecycleCall(t, s, "POST", "/api/v1/admin/providers", `{"id":"receipt-svc","name":"Receipt Service","active":true}`, "", true, 201)
	lifecycleCall(t, s, "POST", "/api/v1/admin/providers/receipt-svc/actions", `{"id":"receipt-svc.item.read","code":"item.read","name":"Read item","riskLevel":"low","grantableToApplications":true}`, "", true, 201)

	// Provider exists with zero activations yet -> 200 exact "[]".
	w := lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations", "", "", true, 200)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("expected JSON [], got %q", w.Body.String())
	}
	var activations []grant.HttpCapabilityActivation

	// PUT provider actions must fail closed on removed visibilityGranting field (422).
	lifecycleCall(t, s, "PUT", "/api/v1/admin/providers/receipt-svc/actions", `{"actions":[{"id":"receipt-svc.item.read","code":"item.read","name":"Read item","riskLevel":"low","visibilityGranting":true,"grantableToApplications":true}]}`, "", true, 422)

	// Register PEP client twice (revision 1 then revision 2).
	putPEP := func(body, ifNoneMatch, ifMatch string) string {
		t.Helper()
		req := httptest.NewRequest("PUT", "/ops/providers/receipt-svc/enforcers/pep-1", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Grant-Master-Key", "master-secret")
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
		}
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT pep expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		return rec.Header().Get("ETag")
	}
	etag1 := putPEP(`{"lifecycle":"active","validUntil":null,"authorizationMode":"application"}`, "*", "")
	_ = putPEP(`{"lifecycle":"active","validUntil":null,"authorizationMode":"user"}`, "", etag1)

	// Verify PEP receipts are returned newest policyRevision first.
	w = lifecycleCall(t, s, "GET", "/ops/providers/receipt-svc/enforcers/pep-1/receipts", "", "", true, 200)
	var receipts []grant.ProviderPepClientReceipt
	if err := json.Unmarshal(w.Body.Bytes(), &receipts); err != nil {
		t.Fatalf("unmarshal receipts: %v", err)
	}
	if len(receipts) != 2 {
		t.Fatalf("expected 2 PEP receipts, got %d: %+v", len(receipts), receipts)
	}
	if receipts[0].PolicyRevision != 2 || receipts[0].AuthorizationMode != "user" || receipts[0].ReceiptID == "" {
		t.Fatalf("unexpected newest receipt: %+v", receipts[0])
	}
	if receipts[1].PolicyRevision != 1 || receipts[1].AuthorizationMode != "application" {
		t.Fatalf("unexpected older receipt: %+v", receipts[1])
	}

	// Stage and activate generation 1, then generation 2.
	stageAndActivate := func(gen uint64, prevGen *uint64, prevDigest *string) grant.HttpCapabilityActivation {
		t.Helper()
		actionID := "receipt-svc.item.read"
		cap := grant.HttpCapability{
			CapabilityID: "item.read",
			Version:      gen,
			Enabled:      true,
			AccessMode:   "authorized",
			Method:       "GET",
			PathTemplate: "/items/{id}",
			ActionID:     &actionID,
			Resource: &grant.HttpCapabilityResource{
				ResourceType: "item",
				ID:           grant.HttpResourceExtractor{Kind: "pathSegment", Name: "id", Format: "asciiToken"},
			},
			Query:    grant.HttpQueryPolicy{Mode: "none"},
			Request:        grant.HttpRequestPolicy{Body: "none", MaxBytes: 0, ForwardHeaders: []string{}},
			Response:       grant.HttpResponsePolicy{MaxBytes: 1024, ForwardHeaders: []string{}, Redirects: "deny"},
		}
		var err error
		cap.ContractDigest, err = grant.HttpCapabilityContractDigest(cap)
		if err != nil {
			t.Fatal(err)
		}
		stage := grant.StageHttpCapabilityGeneration{
			SchemaVersion:            1,
			Generation:               gen,
			ExpectedLatestGeneration: prevGen,
			Capabilities:             []grant.HttpCapability{cap},
		}
		stage.CatalogDigest, err = grant.HttpCapabilityCatalogDigest("receipt-svc", stage)
		if err != nil {
			t.Fatal(err)
		}
		stageBody, _ := json.Marshal(stage)
		lifecycleCall(t, s, "POST", "/api/v1/admin/providers/receipt-svc/http-capability-generations", string(stageBody), "", true, 201)

		actReq := grant.ActivateHttpCapabilityGeneration{
			ExpectedGeneration:    prevGen,
			ExpectedCatalogDigest: prevDigest,
			TargetGeneration:      gen,
			TargetCatalogDigest:   stage.CatalogDigest,
		}
		actBody, _ := json.Marshal(actReq)
		rec := lifecycleCall(t, s, "POST", "/api/v1/admin/providers/receipt-svc/http-capability-active", string(actBody), "", true, 200)
		var out grant.HttpCapabilityActivation
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	act1 := stageAndActivate(1, nil, nil)
	gen1 := uint64(1)
	act2 := stageAndActivate(2, &gen1, &act1.CatalogDigest)

	// Verify activation receipts are returned newest activationSequence first.
	w = lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations", "", "", true, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &activations); err != nil {
		t.Fatalf("unmarshal activations: %v", err)
	}
	if len(activations) != 2 {
		t.Fatalf("expected 2 activation receipts, got %d: %+v", len(activations), activations)
	}
	if activations[0].ActivationSequence != 2 || activations[0].ToGeneration != 2 || activations[0].FromGeneration == nil || *activations[0].FromGeneration != 1 || activations[0].ActivationReceiptID != act2.ActivationReceiptID {
		t.Fatalf("unexpected newest activation: %+v", activations[0])
	}
	if activations[1].ActivationSequence != 1 || activations[1].ToGeneration != 1 || activations[1].FromGeneration != nil || activations[1].ActivationReceiptID != act1.ActivationReceiptID {
		t.Fatalf("unexpected older activation: %+v", activations[1])
	}

	// Keyset pagination & query validation for activations.
	w = lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations?limit=1", "", "", true, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &activations); err != nil || len(activations) != 1 || activations[0].ActivationSequence != 2 {
		t.Fatalf("limit=1 activations: %+v err=%v", activations, err)
	}
	w = lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations?beforeSequence=2&limit=1", "", "", true, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &activations); err != nil || len(activations) != 1 || activations[0].ActivationSequence != 1 {
		t.Fatalf("beforeSequence=2 activations: %+v err=%v", activations, err)
	}
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations?limit=0", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations?limit=201", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations?limit=", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations?limit=1&limit=2", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations?beforeSequence=0", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations?beforeSequence=9223372036854775808", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations?beforeSequence=", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations?beforeSequence=1&beforeSequence=2", "", "", true, 400)

	// Soft-delete PEP client (revision 3) and verify receipts remain readable + paginated + cross-provider isolated.
	reqGet := httptest.NewRequest("GET", "/ops/providers/receipt-svc/enforcers/pep-1", nil)
	reqGet.Header.Set("X-Grant-Master-Key", "master-secret")
	recGet := httptest.NewRecorder()
	s.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET pep expected 200, got %d", recGet.Code)
	}
	_ = putPEP(`{"lifecycle":"deleted","validUntil":null,"authorizationMode":"user"}`, "", recGet.Header().Get("ETag"))

	w = lifecycleCall(t, s, "GET", "/ops/providers/receipt-svc/enforcers/pep-1/receipts?beforeRevision=3&limit=1", "", "", true, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &receipts); err != nil || len(receipts) != 1 || receipts[0].PolicyRevision != 2 {
		t.Fatalf("beforeRevision=3 limit=1 receipts: %+v err=%v", receipts, err)
	}
	lifecycleCall(t, s, "GET", "/ops/providers/receipt-svc/enforcers/pep-1/receipts?beforeRevision=0", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/ops/providers/receipt-svc/enforcers/pep-1/receipts?beforeRevision=", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/ops/providers/receipt-svc/enforcers/pep-1/receipts?beforeRevision=1&beforeRevision=2", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/ops/providers/other-svc/enforcers/pep-1/receipts", "", "", true, 404)

	// Learner mode must fail closed with 503 on both voter-only receipt routes.
	learner := New(s.service, true)
	lifecycleCall(t, learner, "GET", "/api/v1/admin/providers/receipt-svc/http-capability-activations", "", "", true, 503)
	lifecycleCall(t, learner, "GET", "/ops/providers/receipt-svc/enforcers/pep-1/receipts", "", "", true, 503)
}
