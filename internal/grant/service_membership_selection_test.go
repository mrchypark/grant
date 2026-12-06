package grant

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMembershipSelectionServiceSerializedResultLimit(t *testing.T) {
	f, ctx, in := membershipServiceFixture(t)
	in.Scope = "static"
	subject := strings.Repeat("&", 40)
	in.Check.Resource.ID = subject
	for _, q := range []string{
		`UPDATE role_bindings SET resource_id=? WHERE id='read-collection'`,
		`UPDATE user_identities SET external_user_id=? WHERE external_user_id='collection-1'`,
	} {
		if _, err := f.voter.store.Exec(ctx, q, subject); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 40 {
		org := strings.Repeat("&", 220) + fmt.Sprintf("%02d", i)
		if _, err := f.voter.store.Exec(ctx, `INSERT INTO organizations(id,name,created_at,updated_at) VALUES(?,'Escaped','now','now')`, org); err != nil {
			t.Fatal(err)
		}
		if _, err := f.voter.store.Exec(ctx, `INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) SELECT ?,?,user_id,'member','active','now','now' FROM user_identities WHERE external_user_id=?`, fmt.Sprintf("escaped-%d", i), org, subject); err != nil {
			t.Fatal(err)
		}
		if i == 19 {
			got, err := f.voter.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in)
			if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{subject}) || len(got.Memberships) != 22 {
				t.Fatal("valid escaping-heavy neighbor", got, err)
			}
		}
	}
	selection, err := f.voter.store.SelectMembershipSubjects(ctx, MembershipSelectionInput{ActorUserID: "user", Source: *f.voter.cfg.Security.MembershipSource, AuthorizedSubjectIDs: []string{subject}, SelectedOrganizationID: in.SelectedOrganizationID})
	if err != nil {
		t.Fatal("SQL-size check must pass before final transport cap", err)
	}
	var compact bytes.Buffer
	enc := json.NewEncoder(&compact)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(selection); err != nil {
		t.Fatal(err)
	}
	escaped, err := json.Marshal(selection)
	if err != nil || compact.Len() >= membershipSelectionMaxBytes || len(escaped) <= membershipSelectionMaxBytes {
		t.Fatal("fixture must cross only the Go serialization boundary", compact.Len(), len(escaped), err)
	}
	if _, err := f.voter.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in); ErrorStatus(err) != 503 || !strings.Contains(err.Error(), "result byte limit") {
		t.Fatal("escaped final response exceeded transport cap", err)
	}
}

func TestMembershipSelectionServiceResourceTupleCollision(t *testing.T) {
	f, ctx, in := membershipServiceFixture(t)
	for _, q := range []string{
		`INSERT INTO actions(id,provider_id,code,name,risk_level,visibility_granting,grantable_to_applications,created_at,updated_at) VALUES('compos.alternate','compos','alternate','Alternate','low',0,0,'now','now')`,
		`INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES('alternate','conalog-grant','alternate','Alternate','now','now')`,
		`INSERT INTO role_actions(role_id,action_id) VALUES('alternate','compos.alternate')`,
		`INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES('collision-type','user','user','conalog-grant','compos','object','shared-denied','reader','active','conalog-grant','now','now'),('collision-action','user','user','conalog-grant','compos','object_type','shared-denied','alternate','active','conalog-grant','now','now')`,
	} {
		f.exec(t, q)
	}
	for _, svc := range []*Service{f.voter, f.learner} {
		// Other type/action grants have the same identity ID, but cannot enter
		// the original route's checked tuple. The private facade fixes that tuple.
		got, err := svc.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in)
		if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"collection-1"}) {
			t.Fatal("foreign resource tuple became original row authority", got, err)
		}
		exact := in
		exact.Scope = "static"
		exact.Check.Resource.ID = "shared-denied"
		if _, err := svc.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", exact); ErrorStatus(err) != 403 {
			t.Fatal("foreign tuple authorized original exact row", err)
		}
		for _, neighbor := range []ApplicationAuthorizationCheck{
			{Action: "compos.read", Resource: AuthorizationResource{ProviderID: "compos", ResourceType: "object", ID: "shared-denied"}},
			{Action: "compos.alternate", Resource: AuthorizationResource{ProviderID: "compos", ResourceType: "object_type", ID: "shared-denied"}},
		} {
			exact.Check = neighbor
			got, err := svc.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", exact)
			if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"shared-denied"}) {
				t.Fatal("intended tuple's valid neighbor denied", got, err)
			}
		}
	}
}

func membershipServiceFixture(t *testing.T) (*userAuthzFixture, context.Context, MembershipSelectionRequest) {
	f := newUserAuthzFixture(t)
	source := &MembershipIdentitySource{Provider: "goauthy", Issuer: "https://members.example.test"}
	for _, svc := range []*Service{f.voter, f.learner} {
		svc.cfg.Security.MembershipSource = source
	}
	f.exec(t, `INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,last_seen_at,created_at,updated_at) VALUES('gateway-actor','user','gateway','','','qualified:actor','now','now','now')`)
	f.exec(t, `INSERT INTO organizations(id,name,created_at,updated_at) VALUES('third','Third','now','now')`)
	seedMembershipTargets(t, f.voter.store, context.Background(), *source, []string{"collection-1", "shared-denied"}, "conalog-grant")
	f.exec(t, `INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) SELECT 'third-'||user_id,'third',user_id,'member','active','now','now' FROM user_identities WHERE provider='goauthy' AND issuer='https://members.example.test'`)
	f.exec(t, `INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES('coarse-list','user','user','conalog-grant','compos','object_type','directory-root','reader','active','conalog-grant','now','now')`)
	ctx := WithTrustedGatewayIdentity(context.Background(), ExternalIdentity{Provider: "gateway", ExternalUserID: "qualified:actor", ClientID: "peer", TokenClientID: "peer", Active: true})
	return f, ctx, MembershipSelectionRequest{Check: ApplicationAuthorizationCheck{Action: "compos.read", Resource: AuthorizationResource{ProviderID: "compos", ResourceType: "object_type", ID: "directory-root"}}, Scope: "full", SelectedOrganizationID: "third"}
}

func TestMembershipSelectionServiceFencedOriginalScope(t *testing.T) {
	f, ctx, in := membershipServiceFixture(t)
	for _, svc := range []*Service{f.voter, f.learner} {
		got, err := svc.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in)
		if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"collection-1"}) || got.PEPPolicyRevision <= 0 {
			t.Fatal("coarse grant leaked shared target, wrong namespace or missing fence", got, err)
		}
		if len(got.Memberships["third"]) != 1 {
			t.Fatal("target third-org filter required actor membership", got)
		}
		resolved, err := svc.SelectUserMembershipSubjects(ctx, "", "compos", in)
		if err != nil || !reflect.DeepEqual(resolved.SubjectIDs, got.SubjectIDs) {
			t.Fatal("original omitted org context must resolve existing memberships", resolved, err)
		}
		in.SubjectIDs = []string{"shared-denied"}
		got, err = svc.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in)
		if err != nil || len(got.SubjectIDs) != 0 {
			t.Fatal("subject filter replaced authority", got, err)
		}
		in.SubjectIDs = nil
	}
	if f.introspections.Load() != 0 || f.profiles.Load() != 0 {
		t.Fatal("selector authenticated external IdP")
	}
	in.Scope = "static"
	in.Check.Resource.ID = "collection-1"
	if got, err := f.voter.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in); err != nil || len(got.SubjectIDs) != 1 {
		t.Fatal(got, err)
	}
	in.Check.Resource.ID = "shared-denied"
	if _, err := f.voter.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in); ErrorStatus(err) != 403 {
		t.Fatal("denied exact resource", err)
	}
	in.Scope = ""
	if _, err := f.voter.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in); ErrorStatus(err) != 400 {
		t.Fatal("scope omission", err)
	}
	if _, err := f.voter.SelectUserMembershipSubjects(context.Background(), "conalog-grant", "compos", in); ErrorStatus(err) != 403 {
		t.Fatal("raw/no gateway identity", err)
	}
}

func TestMembershipSelectionServiceLiveLeases(t *testing.T) {
	f, ctx, in := membershipServiceFixture(t)
	until := time.Now().UTC().Add(4 * time.Second).Truncate(time.Microsecond).Add(68 * time.Nanosecond)
	f.exec(t, `INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,ends_at,created_at,updated_at) VALUES('membership-lease','delegation','conalog-grant','conalog-grant','active','Window','`+until.Format(agreementTimeLayout)+`','now','now')`)
	f.exec(t, `UPDATE role_bindings SET agreement_id='membership-lease' WHERE id='read-collection'`)
	got, err := f.voter.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in)
	if err != nil || got.ExpiresAt != until.Format(time.RFC3339Nano) {
		t.Fatal("agreement lease lost", got, err)
	}
	in.Scope = "static"
	in.Check.Resource.ID = "collection-1"
	in.Check.Action = "compos.read "
	spaced, err := f.voter.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in)
	if err != nil || spaced.ExpiresAt != until.Format(time.RFC3339Nano) {
		t.Fatal("canonical action lost agreement lease", spaced, err)
	}
	calls := 0
	_, err = f.voter.selectUserMembershipSubjectsAt(ctx, "conalog-grant", "compos", in, func() time.Time {
		calls++
		if calls == 1 {
			return until.Add(-time.Second)
		}
		return until.Add(time.Nanosecond)
	})
	if ErrorStatus(err) != 503 {
		t.Fatal("expired agreement returned selection", err)
	}
	f.exec(t, `UPDATE provider_pep_clients SET valid_until='2000-01-01T00:00:00Z' WHERE provider_id='compos'`)
	if _, err = f.voter.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in); ErrorStatus(err) != 403 {
		t.Fatal("expired policy", err)
	}
}

func TestMembershipSelectionServicePrefixedMapping(t *testing.T) {
	f, ctx, in := membershipServiceFixture(t)
	prefix := "ordinary:%_:"
	for _, svc := range []*Service{f.voter, f.learner} {
		svc.cfg.Security.MembershipSource = &MembershipIdentitySource{Provider: "gateway", SubjectPrefix: prefix}
	}
	f.exec(t, `UPDATE user_identities SET provider='gateway',issuer='',external_user_id='ordinary:%_:'||external_user_id WHERE provider='goauthy' AND issuer='https://members.example.test'`)
	// The actor's gateway link remains qualified:actor, not the target prefix.
	for _, svc := range []*Service{f.voter, f.learner} {
		for _, mode := range []string{"full", "static"} {
			in.Scope = mode
			in.Check.Resource.ID = "collection-1"
			got, err := svc.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in)
			if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"collection-1"}) || got.ExpiresAt == "" {
				t.Fatal("existing qualified actor and projected target scope", got, err)
			}
			in.SubjectIDs = []string{prefix + "collection-1", "shared-denied"}
			got, err = svc.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in)
			if err != nil || len(got.SubjectIDs) != 0 {
				t.Fatal("qualified filter or denied target replaced plain row authority", got, err)
			}
			in.SubjectIDs = nil
		}
	}
	until := time.Now().UTC().Add(4 * time.Second).Truncate(time.Microsecond).Add(37 * time.Nanosecond)
	f.exec(t, `INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,ends_at,created_at,updated_at) VALUES('prefix-lease','delegation','conalog-grant','conalog-grant','active','Window','`+until.Format(agreementTimeLayout)+`','now','now')`)
	f.exec(t, `UPDATE role_bindings SET agreement_id='prefix-lease' WHERE id='read-collection'`)
	got, err := f.voter.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in)
	if err != nil || got.ExpiresAt != until.Format(time.RFC3339Nano) {
		t.Fatal("identity projection lost original agreement lease", got, err)
	}
}
