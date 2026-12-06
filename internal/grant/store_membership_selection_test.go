package grant

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func membershipStoreFixture(t *testing.T) (*Store, context.Context, MembershipSelectionInput) {
	t.Helper()
	ctx := context.Background()
	s, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, q := range []string{
		`INSERT INTO users(id,display_name,active,created_at) VALUES('actor-internal','Actor',1,'now')`,
		`INSERT INTO organizations(id,name,created_at,updated_at) VALUES('a','A','now','now'),('b','B','now','now'),('c','C','now','now'),('old','Old','now','now')`,
		`INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('actor-a','a','actor-internal','member','active','now','now'),('actor-b','b','actor-internal','member','active','now','now')`,
	} {
		if _, err := s.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	return s, ctx, MembershipSelectionInput{ActorUserID: "actor-internal", Source: MembershipIdentitySource{Provider: "goauthy", Issuer: "https://identity.example.test"}, AuthorizedSubjectIDs: []string{}}
}

func seedMembershipTargets(t *testing.T, s *Store, ctx context.Context, source MembershipIdentitySource, ids []string, org string) {
	t.Helper()
	for start := 0; start < len(ids); start += 100 {
		end := min(start+100, len(ids))
		var users, identities, members []string
		var ua, ia, ma []any
		for _, id := range ids[start:end] {
			internal := "internal-" + source.Issuer + source.Provider + id
			users = append(users, "(?,?,1,'now')")
			ua = append(ua, internal, "Profile not exposed")
			identities = append(identities, "(?,?,?,?,?,?,'now','now')")
			ia = append(ia, "identity-"+internal, internal, source.Provider, source.Issuer, source.CollectionID, id)
			members = append(members, "(?,?,?,'member','active','now','now')")
			ma = append(ma, "member-"+internal, org, internal)
		}
		for _, stmt := range []struct {
			q    string
			args []any
		}{
			{"INSERT INTO users(id,display_name,active,created_at) VALUES " + strings.Join(users, ","), ua},
			{"INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,created_at,updated_at) VALUES " + strings.Join(identities, ","), ia},
			{"INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES " + strings.Join(members, ","), ma},
		} {
			if _, err := s.Exec(ctx, stmt.q, stmt.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestMembershipSelectionSharedScopeAndTargetOrganization(t *testing.T) {
	s, ctx, in := membershipStoreFixture(t)
	seedMembershipTargets(t, s, ctx, in.Source, []string{"allowed", "denied", "disabled", "gone", "unmapped"}, "a")
	in.AuthorizedSubjectIDs = []string{"allowed", "disabled", "gone", "unmapped"}
	for _, q := range []string{
		`INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) SELECT 'third-'||user_id,'c',user_id,'member','active','now','now' FROM user_identities WHERE external_user_id IN ('allowed','denied')`,
		`UPDATE users SET active=0 WHERE id IN(SELECT user_id FROM user_identities WHERE external_user_id='disabled')`,
		`DELETE FROM users WHERE id IN(SELECT user_id FROM user_identities WHERE external_user_id='gone')`,
		`DELETE FROM user_identities WHERE external_user_id='unmapped'`,
	} {
		if _, err := s.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.SelectMembershipSubjects(ctx, in)
	if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"allowed", "disabled"}) {
		t.Fatal(got, err)
	}
	if !reflect.DeepEqual(got.Memberships, map[string][]int{"a": {0, 1}, "c": {0}}) {
		t.Fatal(got)
	}
	in.SelectedOrganizationID = "c"
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"allowed"}) {
		t.Fatal("target-only third-org selection", got, err)
	}
	in.SubjectIDs = []string{"denied"}
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || len(got.SubjectIDs) != 0 {
		t.Fatal("caller filter widened authority", got, err)
	}
	in.SubjectIDs = []string{}
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || got.SubjectIDs == nil || len(got.SubjectIDs) != 0 {
		t.Fatal("explicit empty filter", got, err)
	}
	in.SubjectIDs = nil
	in.AuthorizedSubjectIDs = nil
	if _, err = s.SelectMembershipSubjects(ctx, in); ErrorStatus(err) != 503 {
		t.Fatal("scope omission admitted", err)
	}
}

func TestMembershipSelectionNamespacesAndLifecycle(t *testing.T) {
	s, ctx, in := membershipStoreFixture(t)
	seedMembershipTargets(t, s, ctx, in.Source, []string{"same"}, "a")
	other := in.Source
	other.Issuer = "https://other.example.test"
	seedMembershipTargets(t, s, ctx, other, []string{"other-only"}, "a")
	viewer := MembershipIdentitySource{Provider: "viewer"}
	seedMembershipTargets(t, s, ctx, viewer, []string{"viewer-only"}, "a")
	in.AuthorizedSubjectIDs = []string{"same", "other-only", "viewer-only"}
	got, err := s.SelectMembershipSubjects(ctx, in)
	if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"same"}) {
		t.Fatal(got, err)
	}
	in.Source.CollectionID = "separate"
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || len(got.SubjectIDs) != 0 {
		t.Fatal("collection namespace ignored", got, err)
	}
	in.Source.CollectionID = ""
	if _, err = s.Exec(ctx, `UPDATE organization_memberships SET status='removed' WHERE user_id='actor-internal'`); err != nil {
		t.Fatal(err)
	}
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || len(got.SubjectIDs) != 0 {
		t.Fatal("revoked actor membership", got, err)
	}
	if _, err = s.Exec(ctx, `UPDATE organization_memberships SET status='active' WHERE user_id='actor-internal'`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Exec(ctx, `UPDATE organizations SET inactivated_at='now' WHERE id='a'`); err != nil {
		t.Fatal(err)
	}
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || len(got.SubjectIDs) != 0 {
		t.Fatal("inactive shared organization", got, err)
	}
}

func TestMembershipSelectionLiteralSubjectPrefix(t *testing.T) {
	s, ctx, in := membershipStoreFixture(t)
	in.Source.Provider = "gateway"
	in.Source.Issuer = ""
	prefix := "ordinary:%_é:"
	seedMembershipTargets(t, s, ctx, in.Source, []string{prefix + "same", prefix + "second", prefix, "viewer:same", "ordinary:XXé:same", "same"}, "a")
	in.Source.SubjectPrefix = prefix
	in.AuthorizedSubjectIDs = []string{"same", "second"}
	got, err := s.SelectMembershipSubjects(ctx, in)
	if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"same", "second"}) || !reflect.DeepEqual(got.Memberships["a"], []int{0, 1}) {
		t.Fatal("literal prefix must project canonical subjects before authority", got, err)
	}
	in.SubjectIDs = []string{"second"}
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"second"}) {
		t.Fatal("client filter must narrow projected suffix", got, err)
	}
	in.SubjectIDs = nil
	in.AuthorizedSubjectIDs = []string{prefix + "same", "", "viewer:same"}
	// Empty authority entries are malformed, not an empty-tail identity grant.
	if _, err := s.SelectMembershipSubjects(ctx, in); ErrorStatus(err) != 400 {
		t.Fatal("empty canonical subject accepted", err)
	}
	in.AuthorizedSubjectIDs = []string{prefix + "same", "viewer:same"}
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || len(got.SubjectIDs) != 0 {
		t.Fatal("qualified IDs substituted for canonical row scope", got, err)
	}
	in.AuthorizedSubjectIDs = []string{"same"}
	in.Source.SubjectPrefix = "viewer:"
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"same"}) {
		t.Fatal("explicit other fixed namespace neighbor", got, err)
	}
	in.Source.SubjectPrefix = "missing:%_:"
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || len(got.SubjectIDs) != 0 {
		t.Fatal("wildcards or namespace miss widened selection", got, err)
	}
}

func TestMembershipSelectionCompleteAndOverflow(t *testing.T) {
	s, ctx, in := membershipStoreFixture(t)
	ids := make([]string, 1080)
	for i := range ids {
		ids[i] = fmt.Sprintf("subject%08d", i)
	}
	seedMembershipTargets(t, s, ctx, in.Source, ids, "a")
	in.AuthorizedSubjectIDs = ids
	got, err := s.SelectMembershipSubjects(ctx, in)
	if err != nil || !reflect.DeepEqual(got.SubjectIDs, ids) || len(got.Memberships["a"]) != 1080 {
		t.Fatal("complete 1080", len(got.SubjectIDs), err)
	}
	raw, _ := json.Marshal(got)
	if len(raw) > membershipSelectionMaxBytes {
		t.Fatal("oversize result")
	}
	more := make([]string, 1000)
	for i := range more {
		more[i] = strings.Repeat("x", 70) + fmt.Sprintf("%08d", i)
	}
	seedMembershipTargets(t, s, ctx, in.Source, more, "a")
	in.AuthorizedSubjectIDs = more
	if _, err = s.SelectMembershipSubjects(ctx, in); ErrorStatus(err) != 503 {
		t.Fatal("byte overflow", err)
	}
	in.AuthorizedSubjectIDs = make([]string, 5001)
	if _, err = s.SelectMembershipSubjects(ctx, in); ErrorStatus(err) != 503 {
		t.Fatal("ID overflow", err)
	}
}

func TestMembershipSelectionOptionalSharedFilter(t *testing.T) {
	s, ctx, in := membershipStoreFixture(t)
	seedMembershipTargets(t, s, ctx, in.Source, []string{"foreign", "noorg", "denied"}, "c")
	if _, err := s.Exec(ctx, `DELETE FROM organization_memberships WHERE user_id IN (SELECT user_id FROM user_identities WHERE external_user_id='noorg')`); err != nil {
		t.Fatal(err)
	}
	in.AuthorizedSubjectIDs = []string{"foreign", "noorg"}
	yes, no := true, false
	for _, require := range []*bool{nil, &yes, &no} {
		in.RequireSharedOrganization = require
		got, err := s.SelectMembershipSubjects(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		if require != nil && !*require {
			if !reflect.DeepEqual(got.SubjectIDs, []string{"foreign", "noorg"}) || !reflect.DeepEqual(got.Memberships, map[string][]int{"c": {0}}) {
				t.Fatal("data filter removed authorized foreign/no-org target", got)
			}
		} else if len(got.SubjectIDs) != 0 {
			t.Fatal("default/true shared filter changed", got)
		}
	}
	in.SelectedOrganizationID = "c"
	got, err := s.SelectMembershipSubjects(ctx, in)
	if err != nil || !reflect.DeepEqual(got.SubjectIDs, []string{"foreign"}) {
		t.Fatal("target organization filter lost with shared filter false", got, err)
	}
	in.SelectedOrganizationID = ""
	in.SubjectIDs = []string{"denied"}
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || len(got.SubjectIDs) != 0 {
		t.Fatal("false shared filter replaced complete row authority", got, err)
	}
	in.SubjectIDs = nil
	if _, err := s.Exec(ctx, `UPDATE users SET active=0 WHERE id='actor-internal'`); err != nil {
		t.Fatal(err)
	}
	got, err = s.SelectMembershipSubjects(ctx, in)
	if err != nil || len(got.SubjectIDs) != 0 {
		t.Fatal("false shared filter bypassed active actor requirement", got, err)
	}
	in.AuthorizedSubjectIDs = nil
	if _, err := s.SelectMembershipSubjects(ctx, in); ErrorStatus(err) != 503 {
		t.Fatal("false shared filter bypassed mandatory authority", err)
	}
}
