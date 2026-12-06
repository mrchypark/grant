package grant

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDelegatedAuthorizationExactPolicyAndNativeAuthority(t *testing.T) {
	f, ctx, in := authenticatedPolicyFixture(t)
	action := "compos.read"
	cap := HttpCapability{CapabilityID: "authorization.query", Version: 1, Enabled: true, AccessMode: "authorized", Method: "POST", PathTemplate: "/private/query", OrganizationContext: "resolved", ActionID: &action, Resource: &HttpCapabilityResource{ResourceType: "object_type", ID: HttpResourceExtractor{Kind: "constant", Value: "collection"}}, Query: HttpQueryPolicy{Mode: "none"}, Request: HttpRequestPolicy{Body: "json", Authorization: "trusted-identity", MaxBytes: 49152, ContentTypes: []string{"application/json"}}, Response: HttpResponsePolicy{MaxBytes: 49152, Redirects: "deny"}}
	var err error
	cap.Request.ForwardHeaders = []string{"content-type"}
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
	policy := AuthenticatedUserActionPolicy{ProviderID: "compos", ActionID: action, ResourceType: "object_type", SelectionMode: "full", State: "active"}
	input := func() HttpCapabilityDecisionInput {
		pep, err := f.voter.configuredPEP(ctx, "compos")
		if err != nil {
			t.Fatal(err)
		}
		return HttpCapabilityDecisionInput{WireVersion: 2, PEPPolicyRevision: pep.PolicyRevision, ProviderID: "compos", PEPClientID: "user-pep", CatalogGeneration: 1, CatalogDigest: stage.CatalogDigest, CapabilityID: cap.CapabilityID, CapabilityVersion: 1, ContractDigest: cap.ContractDigest, Method: "POST", CanonicalPath: cap.PathTemplate, CanonicalQueryDigest: sha256Text(""), ForwardedHeaderDigest: sha256Text("content-type:application/json"), BodyDigest: sha256Text("{}"), BodyLength: 2, ProviderCredentialDigest: sha256Text(""), ProviderCredential: HttpCapabilityCredentialEvidence{Subject: "qualified:actor", Audience: "peer"}, ResourceType: "object_type", ResourceID: "collection", ResourceEvidence: HttpCapabilityResourceEvidence{Kind: "constant", CanonicalValue: "collection"}, RequestBinding: strings.Repeat("a", 22)}
	}
	check := func(want bool) {
		t.Helper()
		for _, svc := range []*Service{f.voter, f.learner} {
			got, err := svc.DecideHttpCapability(ctx, "", "", input())
			if want && (err != nil || !got.Allowed || got.BodyDigest != sha256Text("{}") || got.ProviderSubject != "qualified:actor" || got.PrincipalDigest != ExposurePrincipalDigest("user", "", "")) {
				t.Fatal("delegated original-user receipt", got, err)
			}
			if !want && err == nil && got.Allowed {
				t.Fatal("unselected carrier allowed", got)
			}
		}
	}
	check(false)
	for _, id := range []string{"", "other.query", cap.CapabilityID} {
		policy.DelegatedAuthorizationCapabilityID = id
		if _, err = f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err != nil {
			t.Fatal(err)
		}
		check(id == cap.CapabilityID)
	}
	old := input()
	policy.DelegatedAuthorizationCapabilityID = ""
	if _, err = f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err != nil {
		t.Fatal(err)
	}
	if _, err = f.learner.DecideHttpCapability(ctx, "", "", old); ErrorStatus(err) != 403 {
		t.Fatal("field removal did not revoke old revision", err)
	}
	check(false)
	policy.DelegatedAuthorizationCapabilityID = cap.CapabilityID
	policy.State = "disabled"
	if _, err = f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err != nil {
		t.Fatal(err)
	}
	check(false)
	policy.State = "active"
	if _, err = f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err != nil {
		t.Fatal(err)
	}
	check(true)
	for _, mutate := range []func(*HttpCapabilityDecisionInput){func(v *HttpCapabilityDecisionInput) { v.ContractDigest = sha256Text("tampered") }, func(v *HttpCapabilityDecisionInput) { v.Method = "PATCH" }, func(v *HttpCapabilityDecisionInput) { v.ResourceType = "other" }} {
		v := input()
		mutate(&v)
		if got, err := f.voter.DecideHttpCapability(ctx, "", "", v); err == nil && got.Allowed {
			t.Fatal("unsigned/mismatched metadata accepted", got)
		}
	}
	if _, err = f.voter.DecideHttpCapability(ctx, "", "conalog-grant", input()); ErrorStatus(err) != 403 {
		t.Fatal("invalid explicit organization", err)
	}
	f.exec(t, `UPDATE users SET active=0 WHERE id='user'`)
	check(false)
	f.exec(t, `UPDATE users SET active=1 WHERE id='user'`)
	f.exec(t, `DELETE FROM user_identities WHERE id='gateway-actor'`)
	check(false)
	f.exec(t, `INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,created_at,updated_at) VALUES('gateway-actor','user','gateway','','','qualified:actor','now','now')`)
	// Carrier admission is not authority for a different body action or static target.
	in.Scope = "full"
	got, err := f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in)
	if err != nil || len(got.SubjectIDs) != 0 {
		t.Fatal("zero-org full must stay empty", got, err)
	}
	in.Scope = "static"
	if _, err = f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in); ErrorStatus(err) != 403 {
		t.Fatal("carrier granted static body target", err)
	}
	in.Check.Action = "compos.unknown"
	if _, err = f.voter.SelectUserMembershipSubjects(ctx, "", "compos", in); err == nil {
		t.Fatal("carrier granted body action")
	}
	in.Check.Action = action
	f.exec(t, `INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('actor-neighbor','conalog-grant','user','member','active','now','now')`)
	in.Check.Resource.ID = "collection-1"
	if _, err = f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in); err != nil {
		t.Fatal("valid body neighbor", err)
	}
	in.Check.Resource.ID = "shared-denied"
	if _, err = f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in); ErrorStatus(err) != 403 {
		t.Fatal("carrier widened body target", err)
	}
	// Mismatched action/type FULL policies cannot select this carrier.
	policy.DelegatedAuthorizationCapabilityID = ""
	if _, err = f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `DELETE FROM organization_memberships WHERE id='actor-neighbor'`)
	policy.ResourceType = "other"
	policy.DelegatedAuthorizationCapabilityID = cap.CapabilityID
	if _, err = f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err != nil {
		t.Fatal(err)
	}
	check(false)
	policy.ResourceType = "object_type"
	f.exec(t, `INSERT INTO actions(id,provider_id,code,name,risk_level,visibility_granting,grantable_to_applications,created_at,updated_at) VALUES('compos.other','compos','other','Other','low',0,0,'now','now')`)
	policy.ActionID = "compos.other"
	if _, err = f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err != nil {
		t.Fatal(err)
	}
	check(false)
	policy.ActionID = action
	policy.SelectionMode = "static"
	if _, err = f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); ErrorStatus(err) != 422 {
		t.Fatal("static delegated permission", err)
	}
}

func TestDelegatedAuthorizationShapeNeighbors(t *testing.T) {
	cap := HttpCapability{CapabilityID: "query", Enabled: true, AccessMode: "authorized", Method: "POST", PathTemplate: "/query", Resource: &HttpCapabilityResource{ID: HttpResourceExtractor{Kind: "constant", Value: "collection"}}, Query: HttpQueryPolicy{Mode: "none"}, Request: HttpRequestPolicy{Body: "json", Authorization: "trusted-identity", MaxBytes: 49152, ContentTypes: []string{"application/json"}}}
	if !delegatedAuthorizationCarrier(cap) {
		t.Fatal("eligible neighbor")
	}
	for _, test := range []struct {
		name   string
		change func(*HttpCapability)
	}{
		{"empty ID", func(v *HttpCapability) { v.CapabilityID = "" }}, {"disabled", func(v *HttpCapability) { v.Enabled = false }}, {"method", func(v *HttpCapability) { v.Method = "PATCH" }}, {"upstream mode", func(v *HttpCapability) { v.Request.Authorization = "service-token" }}, {"dynamic resource", func(v *HttpCapability) {
			v.Resource = &HttpCapabilityResource{ID: HttpResourceExtractor{Kind: "pathSegment", Name: "id"}}
		}}, {"dynamic path", func(v *HttpCapability) { v.PathTemplate = "/query/{id}" }}, {"body", func(v *HttpCapability) { v.Request.Body = "multipart" }}, {"oversize", func(v *HttpCapability) { v.Request.MaxBytes = 49153 }}, {"batch", func(v *HttpCapability) { v.Batch = &HttpBatchPolicy{} }}, {"scope", func(v *HttpCapability) { v.RecordScope = &HttpRecordScopePolicy{} }}, {"projection", func(v *HttpCapability) { v.ResponseProjection = &HttpResponseProjectionPolicy{} }}, {"mutation", func(v *HttpCapability) { v.Request.ScopeBinding = &HttpScopeBindingPolicy{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			v := cap
			test.change(&v)
			if delegatedAuthorizationCarrier(v) {
				t.Fatal("noncarrier shape admitted")
			}
		})
	}
}

func TestDelegatedAuthorizationV8SnapshotPreservesBasePermissions(t *testing.T) {
	f, ctx, _ := authenticatedPolicyFixture(t)
	setAuthenticatedPolicy(t, f.voter, "static", "active")
	setAuthenticatedPolicy(t, f.voter, "full", "active")
	snap, err := f.voter.store.ExportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacy := pepSnapshotFixtureVersion(t, snap, legacySchemaDigestV8())
	policy := AuthenticatedUserActionPolicy{ProviderID: "compos", ActionID: "compos.read", ResourceType: "object_type", SelectionMode: "full", State: "active", DelegatedAuthorizationCapabilityID: "query"}
	if _, err = f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err != nil {
		t.Fatal(err)
	}
	current, err := f.voter.store.ExportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy.State = "disabled"
	if _, err = f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err != nil {
		t.Fatal(err)
	}
	disabled, err := f.voter.store.ExportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		snap      StoreSnapshot
		id, state string
	}{{"v8", legacy, "", "active"}, {"v9active", current, "query", "active"}, {"v9disabled", disabled, "query", "disabled"}} {
		cfg := Config{Database: DatabaseConfig{DataDir: filepath.Join(t.TempDir(), test.name)}}
		if err = RestoreStoreSnapshot(ctx, cfg, test.snap); err != nil {
			t.Fatal(test.name, err)
		}
		store, err := OpenStore(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := store.Query(ctx, ReadStrong, "SELECT selection_mode,state,delegated_authorization_capability_id FROM authenticated_user_action_policies ORDER BY selection_mode")
		if err != nil || len(rows) != 2 || rowString(rows[0], "state") != test.state || rowString(rows[0], "delegated_authorization_capability_id") != test.id || rowString(rows[1], "state") != "active" {
			t.Fatal("authority changed during upgrade", rows, err)
		}
		if err = store.Migrate(ctx); err != nil {
			t.Fatal("append-only migration checksum", err)
		}
		if err = store.Close(); err != nil {
			t.Fatal(err)
		}
	}
	// Bad exact IDs/modes remain rejected even when snapshot digests are recomputed.
	for i, table := range current.Tables {
		if table.Name == "authenticated_user_action_policies" {
			current.Tables[i].Rows[0][7] = "bad id"
			current.Tables[i].Digest, _ = tableDigest(current.Tables[i])
			break
		}
	}
	current.Digest, _ = snapshotDigest(current)
	if err = ValidateStoreSnapshot(current); err == nil {
		t.Fatal("malformed delegated policy restored")
	}
}
