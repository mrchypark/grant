package grant

import (
	"context"
	"testing"
	"time"
)

func TestGatewayUserAuthorizationRealReplicaRevocation(t *testing.T) {
	f := newUserAuthzFixture(t)
	f.exec(t, "INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,created_at,updated_at) VALUES('gateway-identity','user','gateway','','','issuer-scoped-subject','now','now')")
	identity := ExternalIdentity{Provider: "gateway", ExternalUserID: "issuer-scoped-subject", TokenClientID: "pep", TokenAudience: "pep", Active: true, UserInfoVerified: true}
	ctx := WithTrustedGatewayIdentity(t.Context(), identity)
	for _, svc := range []*Service{f.voter, f.learner} {
		svc.cfg.Auth = AuthConfig{ProviderMode: "gateway"}
		out, err := svc.UserBatchCheck(ctx, "", "conalog-grant", "compos", userAuthzChecks())
		if err != nil || len(out.Results) != 3 || !out.Results[0].Allowed || out.Results[1].Allowed || out.Results[2].Allowed || out.PEPPolicyRevision <= 0 {
			t.Fatalf("gateway exact grants: %+v %v", out, err)
		}
		resources := []AuthorizationResource{userAuthzChecks()[0].Resource, userAuthzChecks()[1].Resource}
		scope, err := svc.UserFilter(ctx, "", "conalog-grant", "compos", "compos.read", resources)
		if err != nil || len(scope.ResourceIDs) != 1 || scope.ResourceIDs[0] != "collection-1" {
			t.Fatalf("gateway filter: %+v %v", scope, err)
		}
		lookup, err := svc.UserLookupResources(ctx, "", "conalog-grant", "compos", "object_type", "compos.read", nil, nil)
		if err != nil || len(lookup.ResourceIDs) != 1 || lookup.ResourceIDs[0] != "collection-1" || lookup.PEPPolicyRevision <= 0 {
			t.Fatalf("gateway resource discovery: %+v %v", lookup, err)
		}
		if _, err = svc.UserBatchCheck(t.Context(), "Bearer fake", "conalog-grant", "compos", userAuthzChecks()); ErrorStatus(err) != 403 {
			t.Fatalf("unverified gateway caller admitted: %v", err)
		}
	}
	if f.introspections.Load() != 0 || f.profiles.Load() != 0 {
		t.Fatal("gateway contacted IdP")
	}
	f.exec(t, "UPDATE role_bindings SET state='disabled' WHERE id='read-collection'")
	out, err := f.learner.UserBatchCheck(ctx, "", "conalog-grant", "compos", userAuthzChecks())
	if err != nil || len(out.Results) != 3 || out.Results[0].Allowed {
		t.Fatalf("learner did not observe revocation: %+v %v", out, err)
	}
	f.server.Close()
	if _, err = f.learner.UserBatchCheck(ctx, "", "conalog-grant", "compos", userAuthzChecks()); ErrorStatus(err) != 503 {
		t.Fatalf("learner fence loss did not fail closed: %v", err)
	}
}

func TestGatewayHeaderScope1080SingleFencedReplica(t *testing.T) {
	f := newUserAuthzFixture(t)
	f.exec(t, "DELETE FROM role_bindings WHERE id='read-collection'")
	f.exec(t, `WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<1080)
 INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at)
 SELECT printf('scope-%04d',i),'user','user','conalog-grant','compos','object_type',printf('record%09d',i),'reader','active','conalog-grant','now','now' FROM n`)
	f.exec(t, `INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at)
 VALUES('decoy','user','conalog-grant','conalog-grant','compos','object_type','unrelated','reader','active','conalog-grant','now','now')`)
	action := "compos.read"
	cap := HttpCapability{ActionID: &action, Resource: &HttpCapabilityResource{ResourceType: "object_type", ID: HttpResourceExtractor{Kind: "constant", Value: "records"}}, RecordScope: &HttpRecordScopePolicy{Transport: "header-json", ScopeHeader: "X-Authz-Scope", Grammar: "json", MaxIDs: 5000}}
	principal := applicationAuthorizationContext{UserID: "user", OrganizationID: "conalog-grant"}
	read := func() (*HttpRecordScope, error) {
		return capabilityAuthorizationRead(t.Context(), f.learner, func(ctx context.Context) (*HttpRecordScope, error) {
			return f.learner.authorizedRecordScope(ctx, "compos", cap, principal)
		})
	}
	scope, err := read()
	if err != nil || len(scope.IDs) != 1080 || scope.IDs[0] != "record000000001" || scope.IDs[1079] != "record000001080" {
		t.Fatalf("complete ordered authorized scope: %v %v", scope, err)
	}
	canonical, err := canonicalJSON(scope.IDs, "")
	if err != nil || scope.Digest != digestBytes([]byte(canonical)) {
		t.Fatalf("complete ordered scope digest: %v", err)
	}
	cap.RecordScope.Transport = ""
	if _, err = read(); ErrorStatus(err) != 503 {
		t.Fatalf("legacy candidate overflow did not fail closed: %v", err)
	}
	cap.RecordScope.Transport = "header-json"
	cap.RecordScope.MaxIDs = 1079
	if _, err = read(); ErrorStatus(err) != 503 {
		t.Fatalf("authorized output truncated instead of denied: %v", err)
	}
	cap.RecordScope.MaxIDs = 5000
	f.exec(t, "UPDATE role_bindings SET state='disabled' WHERE id='scope-0001'")
	scope, err = read()
	if err != nil || len(scope.IDs) != 1079 || scope.IDs[0] != "record000000002" {
		t.Fatalf("scope revocation not applied: %v %v", scope, err)
	}
	f.exec(t, "UPDATE role_bindings SET resource_id=printf('%0200d',CAST(substr(id,7) AS INTEGER)) WHERE id LIKE 'scope-%'")
	if _, err = read(); ErrorStatus(err) != 503 {
		t.Fatalf("serialized scope byte overflow did not fail closed: %v", err)
	}
	f.exec(t, `WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<3921)
 INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at)
 SELECT printf('extra-%04d',i),'user','conalog-grant','conalog-grant','compos','object_type',printf('extra%09d',i),'reader','active','conalog-grant','now','now' FROM n`)
	if _, err = read(); ErrorStatus(err) != 503 {
		t.Fatalf("header candidate overflow did not fail closed: %v", err)
	}
	f.server.Close()
	if _, err = read(); ErrorStatus(err) != 503 {
		t.Fatalf("scope fence loss did not fail closed: %v", err)
	}
}

func TestHeaderScopeUsesOneAgreementInstantAndExpiresClosed(t *testing.T) {
	f := newUserAuthzFixture(t)
	instant := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	start, end := instant.Add(-time.Second).Format(agreementTimeLayout), instant.Add(time.Second).Format(agreementTimeLayout)
	if _, err := f.voter.store.Exec(t.Context(), `INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,starts_at,ends_at,created_at,updated_at)
 VALUES('scope-window','delegation','conalog-grant','conalog-grant','active','Window',?,?,'now','now')`, start, end); err != nil {
		t.Fatal(err)
	}
	f.exec(t, "DELETE FROM role_bindings WHERE id='read-collection'")
	f.exec(t, `WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<1001)
 INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,agreement_id,state,created_by_user_id,created_at,updated_at)
 SELECT printf('timed-%04d',i),'user','user','conalog-grant','compos','object_type',printf('record%09d',i),'reader','scope-window','active','conalog-grant','now','now' FROM n`)
	action := "compos.read"
	cap := HttpCapability{ActionID: &action, Resource: &HttpCapabilityResource{ResourceType: "object_type"}, RecordScope: &HttpRecordScopePolicy{Transport: "header-json", MaxIDs: 5000}}
	principal := applicationAuthorizationContext{UserID: "user", OrganizationID: "conalog-grant"}
	read := func(clock func() time.Time) (*HttpRecordScope, error) {
		return capabilityAuthorizationRead(t.Context(), f.learner, func(ctx context.Context) (*HttpRecordScope, error) {
			return f.learner.authorizedHeaderRecordScopeAt(ctx, "compos", cap, principal, clock)
		})
	}
	scope, err := read(func() time.Time { return instant })
	if err != nil || len(scope.IDs) != 1001 || !scope.expiresAt.Equal(instant.Add(time.Second)) {
		t.Fatalf("single validation instant across pages: %v %v", scope, err)
	}
	calls := 0
	scope, err = read(func() time.Time {
		calls++
		if calls >= 3 { // The second page completes after the agreement window.
			return instant.Add(2 * time.Second)
		}
		return instant
	})
	if ErrorStatus(err) != 503 || scope != nil {
		t.Fatalf("page-boundary expiration returned a partial or stale scope: %v %v", scope, err)
	}
}

func TestHeaderScopeReceiptCannotOutliveAgreement(t *testing.T) {
	action := "example.read"
	scope := &HttpRecordScope{IDs: []string{"one"}, expiresAt: time.Now().UTC().Add(time.Second)}
	cap := HttpCapability{ActionID: &action}
	decision, err := httpCapabilityDecisionResult(HttpCapabilityDecisionInput{}, applicationAuthorizationContext{}, cap, ProviderPepClient{Lifecycle: "active"}, true, "allowed", scope, time.Time{})
	if err != nil || !decision.Allowed || decision.ExpiresAt != scope.expiresAt.Format(time.RFC3339Nano) {
		t.Fatal("receipt outlived agreement", decision.ExpiresAt)
	}
	scope.expiresAt = time.Now().Add(-time.Second)
	decision, err = httpCapabilityDecisionResult(HttpCapabilityDecisionInput{}, applicationAuthorizationContext{}, cap, ProviderPepClient{Lifecycle: "active"}, true, "allowed", scope, time.Time{})
	if err != nil || decision.Allowed || decision.Reason != "authorization_lease_expired" {
		t.Fatal("expired final receipt allowed")
	}
}

func TestHTTPReceiptPEPExpiryAtIssuance(t *testing.T) {
	action := "example.read"
	for _, tc := range []struct {
		name, lifecycle, until string
		allowed                bool
	}{
		{"unbounded active", "active", "", true},
		{"near expiry", "active", time.Now().Add(2 * time.Second).UTC().Format(time.RFC3339Nano), true},
		{"expired", "active", time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano), false},
		{"malformed", "active", "invalid", false},
		{"disabled", "disabled", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pep := ProviderPepClient{Lifecycle: tc.lifecycle}
			if tc.until != "" {
				pep.ValidUntil = &tc.until
			}
			out, err := httpCapabilityDecisionResult(HttpCapabilityDecisionInput{}, applicationAuthorizationContext{}, HttpCapability{ActionID: &action}, pep, true, "allowed", nil, time.Time{})
			if !tc.allowed {
				if err == nil || ErrorStatus(err) != 403 || out.Allowed {
					t.Fatalf("issuance did not reject invalid PEP lease: %+v %v", out, err)
				}
				return
			}
			if err != nil || !out.Allowed {
				t.Fatalf("active PEP lease denied: %+v %v", out, err)
			}
			if tc.allowed && tc.until != "" && out.ExpiresAt != tc.until {
				t.Fatalf("receipt outlived near-expiry PEP: %s > %s", out.ExpiresAt, tc.until)
			}
		})
	}
}
