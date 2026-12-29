package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mrchypark/grant/internal/grant"
)

func TestOrgBindingPagination(t *testing.T) {
	s, store := managementTestServerWithStore(t)
	const path = "/api/v1/orgs/owner/bindings"
	get := func(query string) grant.RoleBindingPage {
		t.Helper()
		w := lifecycleCall(t, s, "GET", path+query, "", "owner", false, 200)
		var page grant.RoleBindingPage
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || page.Items == nil {
			t.Fatalf("invalid page: %s", w.Body.String())
		}
		return page
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := store.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE role_bindings SET created_at=? WHERE id=?", "2031-01-01T00:00:00Z", "bind-mgmt")
	for i := 200; i >= 0; i-- {
		stamp := "2030-01-01T00:00:00Z"
		if i == 200 {
			stamp = "2029-01-01T00:00:00Z"
		}
		exec(`INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES(?,'user','owner','owner','grant-management','platform',?,'role-mgmt','disabled','owner',?,?)`, fmt.Sprintf("entry-%03d", i), fmt.Sprint(i), stamp, stamp)
	}
	small := get("?limit=1")
	if len(small.Items) != 1 || small.NextCursor == "" {
		t.Fatal("expected a one-row page with continuation")
	}
	tied := get("?limit=1&cursor=" + small.NextCursor)
	if len(tied.Items) != 1 || tied.Items[0].ID != "entry-001" {
		t.Fatal("cursor skipped tied binding")
	}
	first := get("?consistency=strong")
	if len(first.Items) != 200 || first.NextCursor == "" {
		t.Fatalf("first page: %d", len(first.Items))
	}
	for i, b := range first.Items {
		if b.ID != fmt.Sprintf("entry-%03d", i) || b.SubjectOrganizationID != "owner" {
			t.Fatalf("row %d: %s", i, b.ID)
		}
	}
	exec("DELETE FROM role_bindings WHERE id='entry-199'")
	next := get("?limit=1&cursor=" + first.NextCursor)
	if len(next.Items) != 1 || next.Items[0].ID != "entry-200" {
		t.Fatalf("second page %+v", next)
	}
	if next.NextCursor != "" {
		t.Fatal("unexpected cursor on exact final page")
	}
	for _, q := range []string{"?limit=201", "?limit=0", "?limit=1&limit=2", "?cursor=", "?cursor=bad", "?cursor=%zz", "?cursor=" + strings.Repeat("a", 1025), "?cursor=x&cursor=y"} {
		lifecycleCall(t, s, "GET", path+q, "", "owner", false, 400)
	}
	lifecycleCall(t, s, "GET", path, "", "mgmt-org", false, 403)
	exec("UPDATE organization_memberships SET membership_role='member' WHERE organization_id='owner' AND user_id='owner'")
	lifecycleCall(t, s, "GET", path+"?cursor="+first.NextCursor, "", "owner", false, 403)
}
