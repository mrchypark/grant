package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/grant/internal/grant"
)

func TestMembershipSelectionNativeGatewayIngress(t *testing.T) {
	ctx := context.Background()
	source := &grant.MembershipIdentitySource{Provider: "gateway", SubjectPrefix: "ordinary:%_:"}
	cfg := grant.Config{Auth: grant.AuthConfig{ProviderMode: "gateway"}, Security: grant.SecurityConfig{MasterKey: strings.Repeat("m", 32), AppAuthKey: strings.Repeat("a", 32), TrustedGatewayKey: strings.Repeat("g", 32), HTTPCapabilityPEPClientID: "directory-pep", MembershipSource: source}, Database: grant.DatabaseConfig{DataDir: t.TempDir(), DefaultReadConsistency: grant.ReadStrong}}
	store, err := grant.OpenStore(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	if err = store.EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}
	exec := func(q string) {
		t.Helper()
		if _, err := store.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`INSERT INTO users(id,display_name,active,created_at) VALUES('actor-internal','Actor',1,'now'),('target-internal','Target',0,'now'),('denied-internal','Denied',1,'now')`,
		`INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,created_at,updated_at) VALUES('actor-map','actor-internal','gateway','','','qualified:original','now','now'),('target-map','target-internal','gateway','','','ordinary:%_:legacy-a','now','now'),('denied-map','denied-internal','gateway','','','ordinary:%_:legacy-b','now','now')`,
		`INSERT INTO organizations(id,name,created_at,updated_at) VALUES('third','Third','now','now')`,
		`INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('actor-org','conalog-grant','actor-internal','member','active','now','now'),('target-org','conalog-grant','target-internal','member','active','now','now'),('denied-org','conalog-grant','denied-internal','member','active','now','now'),('target-third','third','target-internal','member','active','now','now')`,
		`INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('records','Records',1,'now','now')`,
		`INSERT INTO actions(id,provider_id,code,name,risk_level,visibility_granting,grantable_to_applications,created_at,updated_at) VALUES('records.read','records','read','Read','low',0,0,'now','now')`,
		`INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES('records-reader','conalog-grant','records-reader','Reader','now','now')`,
		`INSERT INTO role_actions(role_id,action_id) VALUES('records-reader','records.read')`,
		`INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES('row-allow','user','actor-internal','conalog-grant','records','person','legacy-a','records-reader','active','conalog-grant','now','now'),('coarse-allow','user','actor-internal','conalog-grant','records','person','directory-root','records-reader','active','conalog-grant','now','now')`,
	} {
		exec(q)
	}
	svc := grant.NewService(cfg, store)
	mode := "user"
	if _, err := svc.SetProviderPepClientAdmin(ctx, "records", "directory-pep", grant.UpsertProviderPepClient{Lifecycle: "active", AuthorizationMode: &mode}); err != nil {
		t.Fatal(err)
	}
	srv := New(svc, false)
	valid := `{"action":"records.read","resource":{"provider":"records","type":"person","id":"directory-root"},"scope":"full","selectedOrganizationId":"third"}`
	post := func(path, body string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Grant-App-Auth-Key", cfg.Security.AppAuthKey)
		r.Header.Set("X-Grant-Gateway-Key", cfg.Security.TrustedGatewayKey)
		r.Header.Set("X-Grant-Subject", "qualified:original")
		r.Header.Set("X-Grant-Client-Id", "original-client")
		r.Header.Set("X-Organization-ID", "conalog-grant")
		for k, v := range headers {
			if v == "" {
				r.Header.Del(k)
			} else {
				r.Header.Set(k, v)
			}
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}
	request := func(body string, headers map[string]string) *httptest.ResponseRecorder {
		return post("/api/v2/providers/records/authz/membership-selection", body, headers)
	}
	w := request(valid, nil)
	var out grant.MembershipSelectionResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.SubjectIDs) != 1 || out.SubjectIDs[0] != "legacy-a" || len(out.Memberships["third"]) != 1 || out.PEPPolicyRevision <= 0 || out.ExpiresAt == "" {
		t.Fatalf("actual trusted-identity hop: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "displayName") || strings.Contains(w.Body.String(), "email") || strings.Contains(w.Body.String(), "target-internal") {
		t.Fatal("profile/internal principal leakage")
	}
	if resolved := request(valid, map[string]string{"X-Organization-ID": ""}); resolved.Code != 200 {
		t.Fatal("resolved original org context", resolved.Code, resolved.Body.String())
	}
	empty := request(strings.TrimSuffix(valid, "}")+`,"subjectIds":[]}`, nil)
	var emptyResult grant.MembershipSelectionResult
	if empty.Code != 200 || json.Unmarshal(empty.Body.Bytes(), &emptyResult) != nil || emptyResult.SubjectIDs == nil || len(emptyResult.SubjectIDs) != 0 {
		t.Fatal("explicit empty filter", empty.Code, empty.Body.String())
	}
	for _, tc := range []struct {
		name, body string
		headers    map[string]string
		want       int
	}{
		{"missing app key", valid, map[string]string{"X-Grant-App-Auth-Key": ""}, 401},
		{"wrong gateway", valid, map[string]string{"X-Grant-Gateway-Key": "wrong"}, 401},
		{"raw bearer only", valid, map[string]string{"X-Grant-Gateway-Key": "", "Authorization": "Bearer opaque-original"}, 403},
		{"internal ID is not subject", valid, map[string]string{"X-Grant-Subject": "actor-internal"}, 403},
		{"namespace mismatch", valid, map[string]string{"X-Grant-Subject": "original"}, 403},
		{"actor override", strings.TrimSuffix(valid, "}") + `,"actorUserId":"conalog-grant"}`, nil, 422},
		{"source override", strings.TrimSuffix(valid, "}") + `,"source":{"provider":"viewer"}}`, nil, 422},
		{"prefix override", strings.TrimSuffix(valid, "}") + `,"subjectPrefix":"viewer:"}`, nil, 422},
		{"scope omission", strings.Replace(valid, `"scope":"full",`, "", 1), nil, 422},
		{"invalid scope", strings.Replace(valid, `"scope":"full"`, `"scope":"unknown"`, 1), nil, 400},
		{"null filter", strings.TrimSuffix(valid, "}") + `,"subjectIds":null}`, nil, 422},
		{"null shared filter", strings.TrimSuffix(valid, "}") + `,"requireSharedOrganization":null}`, nil, 422},
		{"nonboolean shared filter", strings.TrimSuffix(valid, "}") + `,"requireSharedOrganization":"false"}`, nil, 422},
		{"denied static", strings.Replace(strings.Replace(valid, `"scope":"full"`, `"scope":"static"`, 1), `"id":"directory-root"`, `"id":"legacy-b"`, 1), nil, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(tc.body, tc.headers)
			if w.Code != tc.want {
				t.Fatalf("%d want%d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
	t.Run("optional shared filter preserves original static authority", func(t *testing.T) {
		exec(`INSERT INTO users(id,display_name,active,created_at) VALUES('foreign-internal','Foreign',1,'now'),('noorg-internal','No org',1,'now'),('foreign-denied-internal','Denied',1,'now')`)
		exec(`INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,created_at,updated_at) VALUES('foreign-map','foreign-internal','gateway','','','ordinary:%_:foreign','now','now'),('noorg-map','noorg-internal','gateway','','','ordinary:%_:noorg','now','now'),('foreign-denied-map','foreign-denied-internal','gateway','','','ordinary:%_:foreign-denied','now','now')`)
		exec(`INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('foreign-third','third','foreign-internal','member','active','now','now'),('foreign-denied-third','third','foreign-denied-internal','member','active','now','now')`)
		exec(`INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES('foreign-allow','user','actor-internal','conalog-grant','records','person','foreign','records-reader','active','conalog-grant','now','now'),('noorg-allow','user','actor-internal','conalog-grant','records','person','noorg','records-reader','active','conalog-grant','now','now')`)
		for _, id := range []string{"foreign", "noorg"} {
			base := `{"action":"records.read","resource":{"provider":"records","type":"person","id":"` + id + `"},"scope":"static"}`
			for _, flag := range []string{"", `,"requireSharedOrganization":true`, `,"requireSharedOrganization":false`} {
				w := request(strings.TrimSuffix(base, "}")+flag+"}", nil)
				var result grant.MembershipSelectionResult
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
					t.Fatalf("%s flag %s: %d %s", id, flag, w.Code, w.Body.String())
				}
				if strings.Contains(flag, "false") {
					if len(result.SubjectIDs) != 1 || result.SubjectIDs[0] != id || result.Memberships == nil || (id == "noorg" && len(result.Memberships) != 0) {
						t.Fatal("authorized foreign/no-org target lost", result)
					}
				} else if len(result.SubjectIDs) != 0 {
					t.Fatal("default/true shared filter widened", result)
				}
			}
			filtered := strings.TrimSuffix(base, "}") + `,"requireSharedOrganization":false,"subjectIds":[]}`
			w := request(filtered, nil)
			var result grant.MembershipSelectionResult
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.SubjectIDs) != 0 {
				t.Fatal("optional filter replaced client intersection", w.Code, w.Body.String())
			}
		}
		denied := `{"action":"records.read","resource":{"provider":"records","type":"person","id":"foreign-denied"},"scope":"static","requireSharedOrganization":false}`
		if w := request(denied, nil); w.Code != 403 {
			t.Fatal("false shared filter created foreign row authority", w.Code, w.Body.String())
		}
		for _, flag := range []string{"", `,"requireSharedOrganization":true`} {
			w := request(strings.TrimSuffix(valid, "}")+flag+"}", nil)
			var result grant.MembershipSelectionResult
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.SubjectIDs) != 1 || result.SubjectIDs[0] != "legacy-a" {
				t.Fatal("shared full-list neighbor changed", w.Code, w.Body.String())
			}
		}
	})
	t.Run("authenticated zero-org native and root policy", func(t *testing.T) {
		exec(`DELETE FROM organization_memberships WHERE user_id='actor-internal'`)
		exec(`INSERT INTO actions(id,provider_id,code,name,risk_level,visibility_granting,grantable_to_applications,created_at,updated_at) VALUES('records.view','records','view','View','low',0,0,'now','now')`)
		exec(`INSERT INTO users(id,display_name,active,created_at) VALUES('zero-target','No organization target',1,'now')`)
		exec(`INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,created_at,updated_at) VALUES('zero-map','zero-target','gateway','','','ordinary:%_:zero','now','now')`)
		putPolicy := func(action, mode, state, key, extra string) *httptest.ResponseRecorder {
			body := `{"providerId":"records","actionId":"` + action + `","resourceType":"person","selectionMode":"` + mode + `","state":"` + state + `"` + extra + `}`
			r := httptest.NewRequest("PUT", "/ops/authenticated-user-action-policies", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			if key != "" {
				r.Header.Set("X-Grant-Master-Key", key)
			}
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, r)
			return w
		}
		if w := putPolicy("records.view", "static", "active", "", ""); w.Code != 401 {
			t.Fatal("nonoperator policy mutation", w.Code, w.Body.String())
		}
		if w := putPolicy("records.view", "static", "active", cfg.Security.MasterKey, `,"actorUserId":"actor-internal"`); w.Code != 422 {
			t.Fatal("policy body not closed", w.Code, w.Body.String())
		}
		for _, test := range []struct{ action, mode string }{{"records.view", "static"}, {"records.read", "full"}} {
			if w := putPolicy(test.action, test.mode, "active", cfg.Security.MasterKey, ""); w.Code != 200 {
				t.Fatal("explicit master policy", w.Code, w.Body.String())
			}
		}
		emptyPointer := ""
		caps := []grant.HttpCapability{}
		for _, test := range []struct{ id, action, path, kind, value string }{{"view", "records.view", "/directory/{id}", "pathSegment", ""}, {"list", "records.read", "/directory", "constant", "directory"}, {"wrong-mode-view", "records.view", "/wrong-view", "constant", "directory"}, {"wrong-mode-list", "records.read", "/wrong-list/{id}", "pathSegment", ""}} {
			action := test.action
			extractor := grant.HttpResourceExtractor{Kind: test.kind, Value: test.value}
			if test.kind == "pathSegment" {
				extractor.Name = "id"
				extractor.Format = "asciiToken"
			}
			cap := grant.HttpCapability{CapabilityID: test.id, Version: 1, Enabled: true, AccessMode: "authorized", Method: "GET", PathTemplate: test.path, OrganizationContext: "resolved", Query: grant.HttpQueryPolicy{Mode: "none"}, Request: grant.HttpRequestPolicy{Body: "none", Authorization: "service-token"}, Response: grant.HttpResponsePolicy{MaxBytes: 4096, Redirects: "deny"}, ActionID: &action, Resource: &grant.HttpCapabilityResource{ResourceType: "person", ID: extractor}, ResponseProjection: &grant.HttpResponseProjectionPolicy{RecordPointer: &emptyPointer, Fields: []string{"id"}}}
			if test.kind == "constant" {
				items := "/items"
				cap.ResponseProjection = &grant.HttpResponseProjectionPolicy{ListItemsPointer: &items, Fields: []string{"id"}, EnvelopeFields: []string{"items"}}
			}
			var err error
			cap.ContractDigest, err = grant.HttpCapabilityContractDigest(cap)
			if err != nil {
				t.Fatal(err)
			}
			caps = append(caps, cap)
		}
		stage := grant.StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: caps}
		var err error
		stage.CatalogDigest, err = grant.HttpCapabilityCatalogDigest("records", stage)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = svc.StageHttpCapabilityGenerationAdmin(ctx, "records", stage); err != nil {
			t.Fatal("native stage", err)
		}
		if _, err = svc.ActivateHttpCapabilityGenerationAdmin(ctx, "records", grant.ActivateHttpCapabilityGeneration{TargetGeneration: 1, TargetCatalogDigest: stage.CatalogDigest}); err != nil {
			t.Fatal(err)
		}
		hash := func(v string) string { sum := sha256.Sum256([]byte(v)); return "sha256:" + hex.EncodeToString(sum[:]) }
		rootInput := func(cap grant.HttpCapability) grant.HttpCapabilityDecisionInput {
			path := strings.ReplaceAll(cap.PathTemplate, "{id}", "legacy-a")
			id := cap.Resource.ID.Value
			evidence := grant.HttpCapabilityResourceEvidence{Kind: cap.Resource.ID.Kind, CanonicalValue: id}
			if evidence.Kind == "pathSegment" {
				id = "legacy-a"
				name := "id"
				evidence.Name = &name
				evidence.CanonicalValue = id
			}
			return grant.HttpCapabilityDecisionInput{WireVersion: 2, PEPPolicyRevision: 3, ProviderID: "records", PEPClientID: "directory-pep", CatalogGeneration: 1, CatalogDigest: stage.CatalogDigest, CapabilityID: cap.CapabilityID, CapabilityVersion: 1, ContractDigest: cap.ContractDigest, Method: "GET", CanonicalPath: path, CanonicalQueryDigest: hash(""), ForwardedHeaderDigest: hash(""), BodyDigest: hash(""), ProviderCredentialDigest: hash(""), ResourceType: "person", ResourceID: id, ResourceEvidence: evidence, ProviderCredential: grant.HttpCapabilityCredentialEvidence{Subject: "qualified:original", Audience: "original-client"}, RequestBinding: strings.Repeat("a", 22)}
		}
		for i, cap := range caps {
			input := rootInput(cap)
			raw, _ := json.Marshal(input)
			w := post("/api/v2/http-capabilities/decide", string(raw), map[string]string{"X-Organization-ID": ""})
			if i < 2 {
				var out grant.HttpCapabilityDecision
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Allowed || out.ProviderSubject != "qualified:original" || out.PrincipalDigest != grant.ExposurePrincipalDigest("actor-internal", "", "") {
					t.Fatal("zero-org original USER root", w.Code, w.Body.String())
				}
			} else if w.Code == 200 {
				t.Fatal("catalog extractor static/full confusion", w.Code, w.Body.String())
			}
			if i == 0 {
				if w := post("/api/v2/http-capabilities/decide", string(raw), nil); w.Code != 403 {
					t.Fatal("explicit invalid organization", w.Code, w.Body.String())
				}
			}
		}
		for _, id := range []string{"legacy-a", "zero", "nonexistent"} {
			body := `{"action":"records.view","resource":{"provider":"records","type":"person","id":"` + id + `"},"scope":"static","requireSharedOrganization":false}`
			w := request(body, map[string]string{"X-Organization-ID": ""})
			var result grant.MembershipSelectionResult
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || (id != "nonexistent" && (len(result.SubjectIDs) != 1 || result.SubjectIDs[0] != id)) || (id == "nonexistent" && len(result.SubjectIDs) != 0) || (id == "zero" && len(result.Memberships) != 0) {
				t.Fatal("native zero-org original actor/target", w.Code, w.Body.String())
			}
		}
		w := request(valid, map[string]string{"X-Organization-ID": ""})
		var result grant.MembershipSelectionResult
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.SubjectIDs) != 0 {
			t.Fatal("zero-org full must be complete empty", w.Code, w.Body.String())
		}
		if w := putPolicy("records.view", "static", "disabled", cfg.Security.MasterKey, ""); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		input := rootInput(caps[0])
		raw, _ := json.Marshal(input)
		if w := post("/api/v2/http-capabilities/decide", string(raw), map[string]string{"X-Organization-ID": ""}); w.Code != 403 {
			t.Fatal("policy revision did not invalidate old proof", w.Code, w.Body.String())
		}
		input.PEPPolicyRevision = 4
		raw, _ = json.Marshal(input)
		if w := post("/api/v2/http-capabilities/decide", string(raw), map[string]string{"X-Organization-ID": ""}); w.Code != 403 {
			t.Fatal("current revision borrowed disabled policy", w.Code, w.Body.String())
		}
		body := `{"action":"records.view","resource":{"provider":"records","type":"person","id":"legacy-a"},"scope":"static","requireSharedOrganization":false}`
		if w := request(body, map[string]string{"X-Organization-ID": ""}); w.Code != 403 {
			t.Fatal("revoked native baseline", w.Code, w.Body.String())
		}
		if w := putPolicy("records.view", "static", "active", cfg.Security.MasterKey, ""); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		input.PEPPolicyRevision = 5
		raw, _ = json.Marshal(input)
		exec(`UPDATE users SET active=0 WHERE id='actor-internal'`)
		if w := post("/api/v2/http-capabilities/decide", string(raw), map[string]string{"X-Organization-ID": ""}); w.Code != 403 {
			t.Fatal("inactive original user baseline", w.Code, w.Body.String())
		}
		exec(`UPDATE users SET active=1 WHERE id='actor-internal'`)
		exec(`DELETE FROM user_identities WHERE id='actor-map'`)
		if w := post("/api/v2/http-capabilities/decide", string(raw), map[string]string{"X-Organization-ID": ""}); w.Code != 403 {
			t.Fatal("unmapped original user baseline", w.Code, w.Body.String())
		}
		exec(`INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,created_at,updated_at) VALUES('actor-map','actor-internal','gateway','','','qualified:original','now','now')`)
		w = putPolicy("records.read", "full", "active", cfg.Security.MasterKey, `,"delegatedAuthorizationCapabilityId":"authorization.query"`)
		var persisted grant.AuthenticatedUserActionPolicyResult
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &persisted) != nil || persisted.DelegatedAuthorizationCapabilityID != "authorization.query" {
			t.Fatal("operator exact delegated field", w.Code, w.Body.String())
		}
		for _, extra := range []string{`,"delegatedAuthorizationCapabilityId":null`, `,"delegatedAuthorizationCapabilityId":"bad id"`, `,"DelegatedAuthorizationCapabilityId":"authorization.query"`} {
			if w := putPolicy("records.read", "full", "active", cfg.Security.MasterKey, extra); w.Code != 422 {
				t.Fatal("invalid operator delegated field", w.Code, w.Body.String())
			}
		}
		if w := putPolicy("records.view", "static", "active", cfg.Security.MasterKey, `,"delegatedAuthorizationCapabilityId":"authorization.query"`); w.Code != 422 {
			t.Fatal("static delegated field", w.Code, w.Body.String())
		}
		w = putPolicy("records.read", "full", "active", cfg.Security.MasterKey, "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &persisted) != nil {
			t.Fatal("old operator body", w.Code, w.Body.String())
		}
		var operatorResult map[string]any
		if json.Unmarshal(w.Body.Bytes(), &operatorResult) != nil || operatorResult["delegatedAuthorizationCapabilityId"] != nil {
			t.Fatal("omission did not remove delegation", w.Body.String())
		}
	})
	exec(`UPDATE provider_pep_clients SET valid_until='2000-01-01T00:00:00Z' WHERE provider_id='records'`)
	if w := request(valid, nil); w.Code != 403 {
		t.Fatal("expired policy", w.Code, w.Body.String())
	}
}
