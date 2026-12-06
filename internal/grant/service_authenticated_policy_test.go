package grant

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func authenticatedPolicyFixture(t *testing.T) (*userAuthzFixture, context.Context, MembershipSelectionRequest) {
	f, ctx, in := membershipServiceFixture(t)
	f.exec(t, `DELETE FROM organization_memberships WHERE user_id='user'`)
	in.Scope = "static"
	in.Check.Resource.ID = "shared-denied"
	no := false
	in.RequireSharedOrganization = &no
	return f, ctx, in
}

func setAuthenticatedPolicy(t *testing.T, s *Service, mode, state string) {
	t.Helper()
	_, err := s.SetAuthenticatedUserActionPolicyAdmin(t.Context(), AuthenticatedUserActionPolicy{ProviderID: "compos", ActionID: "compos.read", ResourceType: "object_type", SelectionMode: mode, State: state})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticatedUserPolicyNativeOriginalAuthority(t *testing.T) {
	f, ctx, in := authenticatedPolicyFixture(t)
	for _, svc := range []*Service{f.voter, f.learner} {
		if _, err := svc.SelectUserMembershipSubjects(ctx, "", "compos", in); ErrorStatus(err) != 403 {
			t.Fatal("absent baseline", err)
		}
	}
	setAuthenticatedPolicy(t, f.voter, "static", "active")
	for _, svc := range []*Service{f.voter, f.learner} {
		got, err := svc.SelectUserMembershipSubjects(ctx, "", "compos", in)
		if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"shared-denied"}) || got.PEPPolicyRevision != 2 {
			t.Fatal("zero-org actor checked static policy", got, err)
		}
		issued, _ := time.Parse(time.RFC3339Nano, got.IssuedAt)
		expires, _ := time.Parse(time.RFC3339Nano, got.ExpiresAt)
		if !expires.After(issued) || expires.Sub(issued) > 5*time.Second {
			t.Fatal("unbounded baseline lease", got)
		}
		for _, test := range []struct {
			name   string
			change func(*MembershipSelectionRequest)
		}{
			{"wrong mode", func(v *MembershipSelectionRequest) { v.Scope = "full" }},
			{"wrong type", func(v *MembershipSelectionRequest) { v.Check.Resource.ResourceType = "object" }},
			{"wrong provider", func(v *MembershipSelectionRequest) { v.Check.Resource.ProviderID = "other" }},
		} {
			v := in
			test.change(&v)
			if _, err := svc.SelectUserMembershipSubjects(ctx, "", "compos", v); err == nil {
				t.Fatal(test.name, "admitted")
			}
		}
		if _, err := svc.SelectUserMembershipSubjects(ctx, "conalog-grant", "compos", in); ErrorStatus(err) != 403 {
			t.Fatal("invalid explicit context bypass", err)
		}
		missing := in
		missing.Check.Resource.ID = "nonexistent"
		got, err = svc.SelectUserMembershipSubjects(ctx, "", "compos", missing)
		if err != nil || len(got.SubjectIDs) != 0 {
			t.Fatal("baseline fabricated target", got, err)
		}
	}
	setAuthenticatedPolicy(t, f.voter, "full", "active")
	in.Scope = "full"
	got, err := f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in)
	if err != nil || len(got.SubjectIDs) != 0 {
		t.Fatal("full policy created row authority", got, err)
	}
	f.exec(t, `INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('restore-actor','conalog-grant','user','member','active','now','now')`)
	got, err = f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in)
	if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"collection-1"}) {
		t.Fatal("full baseline widened existing member list", got, err)
	}
	in.Scope = "static"
	setAuthenticatedPolicy(t, f.voter, "static", "disabled")
	in.Check.Resource.ID = "shared-denied"
	if _, err := f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in); ErrorStatus(err) != 403 {
		t.Fatal("revoked baseline borrowed full policy", err)
	}
	setAuthenticatedPolicy(t, f.voter, "static", "active")
	f.exec(t, `UPDATE users SET active=0 WHERE id='user'`)
	if _, err := f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in); ErrorStatus(err) != 403 {
		t.Fatal("inactive original actor", err)
	}
	f.exec(t, `UPDATE users SET active=1 WHERE id='user'`)
	f.exec(t, `DELETE FROM user_identities WHERE id='gateway-actor'`)
	if _, err := f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in); ErrorStatus(err) != 403 {
		t.Fatal("unmapped original actor", err)
	}
}

func TestAuthenticatedUserPolicySnapshotAndLegacyMigration(t *testing.T) {
	ctx := t.Context()
	store, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err = store.EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}
	service := NewService(Config{}, store)
	empty, err := store.ExportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacy := pepSnapshotFixtureVersion(t, empty, legacySchemaDigestV7())
	if err = ValidateStoreSnapshot(legacy); err != nil {
		t.Fatal("actual v7 inventory", err)
	}
	for _, state := range []string{"active", "disabled"} {
		_, err = service.SetAuthenticatedUserActionPolicyAdmin(ctx, AuthenticatedUserActionPolicy{ProviderID: "grant", ActionID: "organization.profile.read", ResourceType: "person", SelectionMode: "static", State: state})
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err = service.SetAuthenticatedUserActionPolicyAdmin(ctx, AuthenticatedUserActionPolicy{ProviderID: "grant", ActionID: "organization.profile.read", ResourceType: "person", SelectionMode: "full", State: "active"}); err != nil {
		t.Fatal(err)
	}
	current, err := store.ExportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if current.SchemaDigest == legacy.SchemaDigest || len(current.Tables) != 32 {
		t.Fatal("policy missing from schema/checksum/inventory")
	}
	legacyV8 := pepSnapshotFixtureVersion(t, current, legacySchemaDigestV8())
	for _, test := range []struct {
		name     string
		snapshot StoreSnapshot
	}{{"v9", current}, {"v8", legacyV8}, {"v7", legacy}} {
		cfg := Config{Database: DatabaseConfig{DataDir: filepath.Join(t.TempDir(), test.name)}}
		if err := RestoreStoreSnapshot(ctx, cfg, test.snapshot); err != nil {
			t.Fatal(test.name, err)
		}
		restored, err := OpenStore(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := restored.Query(ctx, ReadStrong, "SELECT selection_mode,state FROM authenticated_user_action_policies ORDER BY selection_mode")
		if err != nil || (test.name != "v7" && (len(rows) != 2 || rowString(rows[0], "state") != "active" || rowString(rows[1], "state") != "disabled")) || (test.name == "v7" && len(rows) != 0) {
			t.Fatal("restored authority changed", rows, err)
		}
		if err = restored.Migrate(ctx); err != nil {
			t.Fatal("append-only checksums", err)
		}
		if err = restored.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuthenticatedUserPolicyRevocationAndAdmissionFailures(t *testing.T) {
	f, ctx, in := authenticatedPolicyFixture(t)
	setAuthenticatedPolicy(t, f.voter, "static", "active")
	policy := AuthenticatedUserActionPolicy{ProviderID: "compos", ActionID: "compos.read", ResourceType: "object_type", SelectionMode: "static", State: "active"}
	f.exec(t, `UPDATE service_providers SET active=0 WHERE id='compos'`)
	if _, err := f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err == nil {
		t.Fatal("inactive provider enabled baseline")
	}
	policy.State = "disabled"
	if _, err := f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err != nil {
		t.Fatal("inactive dependency blocked revocation", err)
	}
	f.exec(t, `UPDATE service_providers SET active=1 WHERE id='compos'`)
	setAuthenticatedPolicy(t, f.voter, "static", "active")
	changed := false
	_, err := f.voter.selectUserMembershipSubjectsAt(ctx, "", "compos", in, func() time.Time {
		if !changed {
			changed = true
			setAuthenticatedPolicy(t, f.voter, "static", "disabled")
		}
		return time.Now()
	})
	if err == nil {
		t.Fatal("mid-read policy revocation issued authority")
	}
	setAuthenticatedPolicy(t, f.voter, "static", "active")
	f.exec(t, `UPDATE provider_pep_clients SET valid_until='2000-01-01T00:00:00Z' WHERE provider_id='compos'`)
	if _, err := f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in); ErrorStatus(err) != 403 {
		t.Fatal("expired PEP approved baseline", err)
	}
	f.exec(t, `UPDATE provider_pep_clients SET valid_until=NULL,policy_revision=9223372036854775807 WHERE provider_id='compos'`)
	if _, err := f.voter.SetAuthenticatedUserActionPolicyAdmin(ctx, policy); err == nil {
		t.Fatal("revision overflow committed policy")
	}
	rows, err := f.voter.store.Query(ctx, ReadStrong, `SELECT state FROM authenticated_user_action_policies WHERE provider_id='compos' AND selection_mode='static'`)
	if err != nil || len(rows) != 1 || rowString(rows[0], "state") != "active" {
		t.Fatal("failed revision update changed permission", rows, err)
	}
	f.server.Close()
	if _, err := f.learner.SelectUserMembershipSubjects(ctx, "", "compos", in); ErrorStatus(err) != 503 {
		t.Fatal("baseline bypassed live quorum fence", err)
	}
}
