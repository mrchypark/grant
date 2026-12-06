package grant

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

func resolvedContextFixture(t *testing.T) (*userAuthzFixture, context.Context, ExternalIdentity, HttpCapability) {
	t.Helper()
	f := newUserAuthzFixture(t)
	for _, sql := range []string{
		`INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,created_at,updated_at) VALUES('resolved-user','user','gateway','','','resolved-subject','now','now')`,
		`INSERT INTO organizations(id,name,created_at,updated_at) VALUES('z-org','Second context','now','now')`,
		`INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('resolved-member','z-org','user','member','active','now','now')`,
		`INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES('z-reader','z-org','reader','Reader','now','now')`,
		`INSERT INTO role_actions(role_id,action_id) VALUES('z-reader','compos.read')`,
		`INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES('z-unique','user','user','z-org','compos','object_type','collection-2','z-reader','active','conalog-grant','now','now'),('z-overlap','user','user','z-org','compos','object_type','collection-1','z-reader','active','conalog-grant','now','now')`,
	} {
		f.exec(t, sql)
	}
	identity := ExternalIdentity{Provider: "gateway", ExternalUserID: "resolved-subject", ClientID: "resolved-app", TokenClientID: "resolved-app", TokenAudience: "resolved-app", Active: true, UserInfoVerified: true}
	ctx := WithTrustedGatewayIdentity(t.Context(), identity)
	action := "compos.read"
	cap := HttpCapability{OrganizationContext: "resolved", ActionID: &action, Resource: &HttpCapabilityResource{ResourceType: "object_type", ID: HttpResourceExtractor{Kind: "constant", Value: "collection"}}, RecordScope: &HttpRecordScopePolicy{Transport: "header-json", ScopeHeader: "X-Authz-Scope", Grammar: "json", MaxIDs: 5000}}
	return f, ctx, identity, cap
}

func resolvedContextRead(ctx context.Context, svc *Service, identity ExternalIdentity, cap HttpCapability, resource string, clock func() time.Time) (HttpCapabilityDecision, error) {
	return capabilityAuthorizationRead(ctx, svc, func(ctx context.Context) (HttpCapabilityDecision, error) {
		pep, err := svc.configuredPEP(ctx, "compos")
		if err != nil {
			return HttpCapabilityDecision{}, err
		}
		r := HttpCapabilityDecisionInput{WireVersion: 2, ProviderID: "compos", ResourceType: "object_type", ResourceID: resource}
		return svc.resolvedCapabilityDecisionAt(ctx, "", r, pep, cap, identity, clock)
	})
}

func TestResolvedContextsNativeUnionAnyAndRevocation(t *testing.T) {
	f, ctx, identity, cap := resolvedContextFixture(t)
	for _, svc := range []*Service{f.voter, f.learner} {
		fences := f.fences.Load()
		out, err := resolvedContextRead(ctx, svc, identity, cap, "collection", time.Now)
		if err != nil || out.RecordScope == nil || !reflect.DeepEqual(out.RecordScope.IDs, []string{"collection-1", "collection-2"}) {
			t.Fatalf("complete native membership union: %+v %v", out, err)
		}
		canonical, _ := canonicalJSON(out.RecordScope.IDs, "")
		if out.RecordScope.Digest != digestBytes([]byte(canonical)) {
			t.Fatal("union digest mismatch")
		}
		if svc == f.learner && f.fences.Load()-fences != 1 {
			t.Fatal("resolved union nested or skipped the one outer fence")
		}
		single := cap
		single.RecordScope = nil
		out, err = resolvedContextRead(ctx, svc, identity, single, "collection-2", time.Now)
		if err != nil || !out.Allowed {
			t.Fatalf("later context must allow after first context denies: %+v %v", out, err)
		}
		out, err = resolvedContextRead(ctx, svc, identity, single, "unbound", time.Now)
		if err != nil || out.Allowed {
			t.Fatalf("membership alone granted an action: %+v %v", out, err)
		}
		// Exact context checks remain the native evaluator, not the resolved union.
		explicit, err := svc.UserBatchCheck(ctx, "", "conalog-grant", "compos", []ApplicationAuthorizationCheck{{Action: "compos.read", Resource: AuthorizationResource{ProviderID: "compos", ResourceType: "object_type", ID: "collection-2"}}})
		if err != nil || explicit.Results[0].Allowed {
			t.Fatal("explicit first context borrowed second context authority", err)
		}
	}
	for _, change := range []struct{ sql, restore string }{
		{`UPDATE organization_memberships SET status='disabled' WHERE id='resolved-member'`, `UPDATE organization_memberships SET status='active' WHERE id='resolved-member'`},
		{`UPDATE organizations SET inactivated_at='now' WHERE id='z-org'`, `UPDATE organizations SET inactivated_at=NULL WHERE id='z-org'`},
		{`UPDATE role_bindings SET state='revoked' WHERE id='z-unique'`, `UPDATE role_bindings SET state='active' WHERE id='z-unique'`},
	} {
		f.exec(t, change.sql)
		out, err := resolvedContextRead(ctx, f.learner, identity, cap, "collection", time.Now)
		if err != nil || !reflect.DeepEqual(out.RecordScope.IDs, []string{"collection-1"}) {
			t.Fatalf("native revocation lost: %+v %v", out, err)
		}
		f.exec(t, change.restore)
	}
	f.exec(t, `UPDATE users SET active=0 WHERE id='user'`)
	if _, err := resolvedContextRead(ctx, f.learner, identity, cap, "collection", time.Now); ErrorStatus(err) != 403 {
		t.Fatal("inactive user resolved contexts", err)
	}
	f.exec(t, `UPDATE users SET active=1 WHERE id='user'`)
	f.server.Close()
	if out, err := resolvedContextRead(ctx, f.learner, identity, cap, "collection", time.Now); ErrorStatus(err) != 503 || out.RecordScope != nil {
		t.Fatal("learner dependency failure returned partial union or MAIN fallback", err)
	}
}

func TestResolvedContextsOverflowFailsWhole(t *testing.T) {
	f, ctx, identity, cap := resolvedContextFixture(t)
	cap.RecordScope.MaxIDs = 1
	if out, err := resolvedContextRead(ctx, f.voter, identity, cap, "collection", time.Now); ErrorStatus(err) != 503 || out.RecordScope != nil {
		t.Fatal("ID overflow returned a partial scope", err)
	}
	cap.RecordScope.MaxIDs = 5000
	for _, org := range []string{"conalog-grant", "z-org"} {
		role := "reader"
		if org == "z-org" {
			role = "z-reader"
		}
		f.exec(t, `WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<100) INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) SELECT '`+org+`-'||i,'user','user','`+org+`','compos','object_type','`+org+`-'||printf('%03d',i)||printf('%0235d',0),'`+role+`','active','conalog-grant','now','now' FROM n`)
	}
	if out, err := resolvedContextRead(ctx, f.voter, identity, cap, "collection", time.Now); ErrorStatus(err) != 503 || out.RecordScope != nil {
		t.Fatal("combined byte overflow returned partial scope", err)
	}
	f.exec(t, `WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<999) INSERT INTO organizations(id,name,created_at,updated_at) SELECT 'overflow-'||i,'Context','now','now' FROM n`)
	f.exec(t, `INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) SELECT id,id,'user','member','active','now','now' FROM organizations WHERE id LIKE 'overflow-%'`)
	if out, err := resolvedContextRead(ctx, f.voter, identity, cap, "collection", time.Now); ErrorStatus(err) != 503 || out.RecordScope != nil {
		t.Fatal("candidate limit+1 returned partial scope", err)
	}
}

func TestResolvedContextsOneTimeAndLiveLease(t *testing.T) {
	f, ctx, identity, cap := resolvedContextFixture(t)
	instant := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	for _, org := range []string{"conalog-grant", "z-org"} {
		end := instant.Add(time.Second)
		if org == "conalog-grant" {
			end = instant.Add(3 * time.Second)
		}
		if _, err := f.voter.store.Exec(t.Context(), `INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,starts_at,ends_at,created_at,updated_at) VALUES(?,'delegation',?,?,'active','Window',?,?,'now','now')`, org, org, org, instant.Add(-time.Second).Format(agreementTimeLayout), end.Format(agreementTimeLayout)); err != nil {
			t.Fatal(err)
		}
		f.exec(t, `UPDATE role_bindings SET agreement_id='`+org+`' WHERE subject_organization_id='`+org+`'`)
	}
	out, err := resolvedContextRead(ctx, f.voter, identity, cap, "collection", func() time.Time { return instant })
	if err != nil || !reflect.DeepEqual(out.RecordScope.IDs, []string{"collection-1", "collection-2"}) {
		t.Fatalf("all contexts must share the exact validation time: %+v %v", out, err)
	}
	if !out.RecordScope.expiresAt.Equal(instant.Add(time.Second)) {
		t.Fatal("union lost the minimum contributing agreement lease")
	}
	calls := 0
	if out, err := resolvedContextRead(ctx, f.voter, identity, cap, "collection", func() time.Time {
		calls++
		if calls == 1 {
			return instant
		}
		return instant.Add(2 * time.Second)
	}); ErrorStatus(err) != 503 || out.RecordScope != nil {
		t.Fatal("live clock expired after fixed-time evaluation but union escaped", err)
	}
	f.exec(t, `UPDATE agreements SET status='revoked' WHERE id='z-org'`)
	out, err = resolvedContextRead(ctx, f.voter, identity, cap, "collection", func() time.Time { return instant })
	if err != nil || !reflect.DeepEqual(out.RecordScope.IDs, []string{"collection-1"}) {
		t.Fatal("agreement revocation did not narrow contexts", err)
	}
}

func TestResolvedContextsSnapshotRetryDropsUnion(t *testing.T) {
	f, ctx, identity, cap := resolvedContextFixture(t)
	f.exec(t, `INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,ends_at,created_at,updated_at) VALUES('retry-lease','delegation','z-org','z-org','active','Window','`+time.Now().UTC().Add(time.Hour).Format(agreementTimeLayout)+`','now','now')`)
	f.exec(t, `UPDATE role_bindings SET agreement_id='retry-lease' WHERE subject_organization_id='z-org'`)
	queries := 0
	f.learner.store.afterReplicaQuery = func(_ context.Context, sql string) {
		if !strings.Contains(sql, "SELECT DISTINCT c.resource_id") {
			return
		}
		queries++
		if queries == 2 {
			f.exec(t, `UPDATE role_bindings SET state='revoked' WHERE subject_organization_id='z-org'`)
			if err := f.learner.store.replica.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	defer func() { f.learner.store.afterReplicaQuery = nil }()
	out, err := resolvedContextRead(ctx, f.learner, identity, cap, "collection", time.Now)
	if err != nil || queries < 3 || !reflect.DeepEqual(out.RecordScope.IDs, []string{"collection-1"}) || !out.RecordScope.expiresAt.IsZero() {
		t.Fatalf("retry retained partial first-attempt union: %+v queries=%d err=%v", out, queries, err)
	}
	f.exec(t, `UPDATE role_bindings SET state='active' WHERE subject_organization_id='z-org'`)
	queries = 0
	f.learner.store.afterReplicaQuery = func(_ context.Context, sql string) {
		if !strings.Contains(sql, "WITH requested") {
			return
		}
		queries++
		if queries == 2 {
			f.exec(t, `UPDATE role_bindings SET state='revoked' WHERE subject_organization_id='z-org'`)
			if err := f.learner.store.replica.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	cap.RecordScope = nil
	out, err = resolvedContextRead(ctx, f.learner, identity, cap, "collection-2", time.Now)
	if err != nil || queries < 3 || out.Allowed {
		t.Fatalf("retry retained first-attempt native allow: %+v queries=%d err=%v", out, queries, err)
	}
}

func TestResolvedContextsInterruptedReadDropsEarlierAllow(t *testing.T) {
	f, ctx, identity, cap := resolvedContextFixture(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f.voter.store.afterReplicaQuery = func(_ context.Context, sql string) {
		if strings.Contains(sql, "SELECT DISTINCT c.resource_id") {
			cancel()
		}
	}
	defer func() { f.voter.store.afterReplicaQuery = nil }()
	out, err := resolvedContextRead(ctx, f.voter, identity, cap, "collection", time.Now)
	if err == nil || out.RecordScope != nil || out.Allowed {
		t.Fatal("failed read after earlier authorized context returned partial scope")
	}
}

func TestResolvedContextsPreserveApplicationOwnershipActionAndConsent(t *testing.T) {
	f, ctx, identity, cap := resolvedContextFixture(t)
	f.exec(t, `INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,created_by_user_id,created_at,updated_at) VALUES('resolved-app','conalog-grant','resolved-app','App','confidential','server',0,'explicit',1,'ready','conalog-grant','now','now')`)
	f.exec(t, `INSERT INTO application_actions(application_id,action_id) VALUES('resolved-app','compos.read')`)
	f.exec(t, `INSERT INTO application_grants(id,user_id,application_id,organization_id,status,consented_at,created_at,updated_at) VALUES('resolved-consent','user','resolved-app','conalog-grant','active','now','now','now')`)
	f.exec(t, `INSERT INTO application_grant_actions(application_grant_id,action_id) VALUES('resolved-consent','compos.read')`)
	f.exec(t, `UPDATE actions SET grantable_to_applications=1 WHERE id='compos.read'`)
	f.exec(t, `UPDATE provider_pep_clients SET authorization_mode='application',policy_revision=policy_revision+1 WHERE provider_id='compos'`)
	f.voter.cfg.Auth.Goauthy.ApplicationID = "resolved-app"
	out, err := resolvedContextRead(ctx, f.voter, identity, cap, "collection", time.Now)
	if err != nil || !reflect.DeepEqual(out.RecordScope.IDs, []string{"collection-1"}) {
		t.Fatalf("application borrowed second context outside its owning organization: %+v %v", out, err)
	}
	if out.PrincipalDigest != ExposurePrincipalDigest("user", "", "resolved-app") || out.PrincipalDigest == ExposurePrincipalDigest("user", "", "") || out.PrincipalDigest == ExposurePrincipalDigest("user", "", "another-app") {
		t.Fatal("resolved application receipt lost the evaluated application identity")
	}
	f.exec(t, `UPDATE role_bindings SET state='revoked' WHERE id='read-collection'`)
	out, err = resolvedContextRead(ctx, f.voter, identity, cap, "collection", time.Now)
	if err != nil || !out.Allowed || out.RecordScope == nil || len(out.RecordScope.IDs) != 0 || out.PrincipalDigest != ExposurePrincipalDigest("user", "", "resolved-app") {
		t.Fatalf("admitted application with no resource rights lost its valid empty scope: %+v %v", out, err)
	}
	f.exec(t, `UPDATE role_bindings SET state='active' WHERE id='read-collection'`)
	for _, change := range []struct{ sql, restore string }{
		{`UPDATE application_grants SET status='revoked' WHERE id='resolved-consent'`, `UPDATE application_grants SET status='active' WHERE id='resolved-consent'`},
		{`DELETE FROM application_actions WHERE application_id='resolved-app'`, `INSERT INTO application_actions(application_id,action_id) VALUES('resolved-app','compos.read')`},
	} {
		f.exec(t, change.sql)
		out, err := resolvedContextRead(ctx, f.voter, identity, cap, "collection", time.Now)
		if ErrorStatus(err) != 403 || out.Allowed || out.RecordScope != nil {
			t.Fatalf("application admission or consent bypassed: %+v %v", out, err)
		}
		f.exec(t, change.restore)
	}
	// Earlier denied contexts must not hide the configured application's later owning context.
	f.exec(t, `UPDATE application_grants SET status='revoked' WHERE id='resolved-consent'`)
	f.exec(t, `INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,created_by_user_id,created_at,updated_at) VALUES('resolved-app-b','z-org','resolved-app-b','Second app','confidential','server',1,'auto_approve',1,'ready','conalog-grant','now','now')`)
	f.exec(t, `INSERT INTO application_actions(application_id,action_id) VALUES('resolved-app-b','compos.read')`)
	f.voter.cfg.Auth.Goauthy.ApplicationID = "resolved-app-b"
	out, err = resolvedContextRead(ctx, f.voter, identity, cap, "collection", time.Now)
	if err != nil || out.RecordScope == nil || !reflect.DeepEqual(out.RecordScope.IDs, []string{"collection-1", "collection-2"}) || out.PrincipalDigest != ExposurePrincipalDigest("user", "", "resolved-app-b") {
		t.Fatalf("later admitted context did not replace earlier denied application context: %+v %v", out, err)
	}
}

func TestExactCapabilityAgreementLeaseContextParity(t *testing.T) {
	for _, mode := range []string{"user", "application"} {
		t.Run(mode, func(t *testing.T) {
			f, ctx, _, cap := resolvedContextFixture(t)
			f.voter.cfg.Auth = AuthConfig{ProviderMode: "gateway"}
			f.learner.cfg.Auth = AuthConfig{ProviderMode: "gateway"}
			if mode == "application" {
				f.exec(t, `INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,rauthy_client_id,created_by_user_id,created_at,updated_at) VALUES('resolved-app','conalog-grant','resolved-app','App','confidential','server',1,'auto_approve',1,'ready','resolved-app','conalog-grant','now','now')`)
				f.exec(t, `INSERT INTO application_actions(application_id,action_id) VALUES('resolved-app','compos.read')`)
				f.exec(t, `UPDATE actions SET grantable_to_applications=1 WHERE id='compos.read'`)
				f.exec(t, `UPDATE provider_pep_clients SET authorization_mode='application' WHERE provider_id='compos'`)
			}
			cap.CapabilityID, cap.Version, cap.Enabled, cap.AccessMode = "exact-read", 1, true, "authorized"
			cap.Method, cap.PathTemplate = "GET", "/records/{id}"
			cap.Query, cap.Request, cap.Response = HttpQueryPolicy{Mode: "none"}, HttpRequestPolicy{Body: "none"}, HttpResponsePolicy{MaxBytes: 1024, Redirects: "deny"}
			cap.RecordScope = nil
			cap.Resource.ID = HttpResourceExtractor{Kind: "pathSegment", Name: "id", Format: "asciiToken"}
			var err error
			cap.ContractDigest, err = HttpCapabilityContractDigest(cap)
			if err != nil {
				t.Fatal(err)
			}
			stage := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []HttpCapability{cap}}
			stage.CatalogDigest, err = HttpCapabilityCatalogDigest("compos", stage)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.voter.StageHttpCapabilityGenerationAdmin(ctx, "compos", stage); err != nil {
				t.Fatal(err)
			}
			if _, err = f.voter.ActivateHttpCapabilityGenerationAdmin(ctx, "compos", ActivateHttpCapabilityGeneration{TargetGeneration: 1, TargetCatalogDigest: stage.CatalogDigest}); err != nil {
				t.Fatal(err)
			}
			until := time.Now().UTC().Add(4 * time.Second).Truncate(time.Microsecond).Add(68 * time.Nanosecond).Format(agreementTimeLayout)
			f.exec(t, `INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,ends_at,created_at,updated_at) VALUES('exact-lease','delegation','conalog-grant','conalog-grant','active','Window','`+until+`','now','now')`)
			f.exec(t, `UPDATE role_bindings SET agreement_id='exact-lease' WHERE id='read-collection'`)
			f.exec(t, `UPDATE role_bindings SET state='disabled' WHERE id='z-overlap'`)
			name := "id"
			in := HttpCapabilityDecisionInput{WireVersion: 2, PEPPolicyRevision: 1, ProviderID: "compos", PEPClientID: "user-pep", CatalogGeneration: 1, CatalogDigest: stage.CatalogDigest, CapabilityID: cap.CapabilityID, CapabilityVersion: 1, ContractDigest: cap.ContractDigest, Method: "GET", CanonicalPath: "/records/collection-1", CanonicalQueryDigest: sha256Text(""), ForwardedHeaderDigest: sha256Text(""), BodyDigest: sha256Text(""), ProviderCredentialDigest: sha256Text(""), ResourceType: "object_type", ResourceID: "collection-1", ResourceEvidence: HttpCapabilityResourceEvidence{Kind: "pathSegment", Name: &name, CanonicalValue: "collection-1"}, RequestBinding: strings.Repeat("a", 22)}
			in.ProviderCredential = HttpCapabilityCredentialEvidence{Subject: "resolved-subject", Audience: "resolved-app"}
			for _, svc := range []*Service{f.voter, f.learner} {
				for _, org := range []string{"conalog-grant", ""} {
					out, err := svc.DecideHttpCapability(ctx, "", org, in)
					expiry, parseErr := time.Parse(time.RFC3339Nano, out.ExpiresAt)
					want, _ := time.Parse(time.RFC3339Nano, until)
					if err != nil || !out.Allowed || parseErr != nil || !expiry.Equal(want) {
						t.Fatalf("org=%q receipt lost agreement lease: allowed=%v expires=%s want=%s err=%v", org, out.Allowed, out.ExpiresAt, until, err)
					}
				}
			}
			f.exec(t, `UPDATE agreements SET ends_at='`+time.Now().UTC().Add(-time.Second).Format(agreementTimeLayout)+`' WHERE id='exact-lease'`)
			for _, svc := range []*Service{f.voter, f.learner} {
				for _, org := range []string{"conalog-grant", ""} {
					out, err := svc.DecideHttpCapability(ctx, "", org, in)
					if err != nil || out.Allowed {
						t.Fatalf("org=%q expired agreement admitted: %+v %v", org, out, err)
					}
				}
			}
			// The neighboring permanent grant must retain the ordinary receipt TTL.
			f.exec(t, `UPDATE role_bindings SET agreement_id=NULL WHERE id='read-collection'`)
			out, err := f.voter.DecideHttpCapability(ctx, "", "conalog-grant", in)
			issued, _ := time.Parse(time.RFC3339Nano, out.IssuedAt)
			expires, _ := time.Parse(time.RFC3339Nano, out.ExpiresAt)
			if err != nil || !out.Allowed || expires.Sub(issued) != 5*time.Second {
				t.Fatalf("permanent neighboring grant changed: %+v %v", out, err)
			}
		})
	}
}

func TestAgreementLeasePreservesNanoseconds(t *testing.T) {
	f, ctx, _, _ := resolvedContextFixture(t)
	f.exec(t, `INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,created_at,updated_at) VALUES('precision-lease','delegation','conalog-grant','conalog-grant','active','Window','now','now')`)
	f.exec(t, `UPDATE role_bindings SET agreement_id='precision-lease' WHERE id='read-collection'`)
	instant := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		nanos int
	}{
		{"microsecond", 614295000},
		{"nanosecond", 614295068},
		{"single nanosecond", 1},
		{"unbounded", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bound any
			var want time.Time
			if tc.nanos >= 0 {
				want = instant.Add(4*time.Second + time.Duration(tc.nanos))
				bound = want.Format(agreementTimeLayout)
			}
			if _, err := f.voter.store.Exec(ctx, "UPDATE agreements SET ends_at=? WHERE id='precision-lease'", bound); err != nil {
				t.Fatal(err)
			}
			for _, svc := range []*Service{f.voter, f.learner} {
				got, err := capabilityAuthorizationRead(ctx, svc, func(ctx context.Context) (time.Time, error) {
					return svc.actionAgreementExpiry(ctx, "compos", "object_type", "compos.read", "conalog-grant", instant)
				})
				if err != nil || !got.Equal(want) {
					t.Fatalf("lease changed precision or became unbounded: got=%s want=%s err=%v", got, want, err)
				}
			}
		})
	}
}
