package grant

import (
	"slices"
	"testing"
)

func TestPartitionNormalizationRoleIsolation(t *testing.T) {
	ctx, s := serviceFixture(t)
	const provider = "docs"
	exec := func(sql string, args ...any) { t.Helper(); lifecycleExec(t, ctx, s, sql, args...) }
	exec("INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('docs','Docs',1,'now','now')")
	for _, role := range []string{"reader", "editor"} {
		exec("INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES(?,'owner',?,?,'now','now')", role, role, role)
	}
	for _, action := range []string{"read", "list", "edit"} {
		exec("INSERT INTO actions(id,provider_id,code,name,risk_level,grantable_to_applications,created_at,updated_at) VALUES(?,'docs',?,?,'low',0,'now','now')", "docs."+action, action, action)
	}
	exec("INSERT INTO role_actions(role_id,action_id) VALUES('reader','docs.read'),('reader','docs.list'),('editor','docs.edit')")
	for _, b := range []struct{ id, role string }{{"a", "reader"}, {"b", "reader"}, {"c", "editor"}} {
		exec(`INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at)
 VALUES(?,'user','owner','owner','docs','doc',?,?,'active','owner','now','now')`, b.id, b.id, b.role)
	}

	_, source, err := s.store.buildPartitionSource(provider)
	if err != nil {
		t.Fatal(err)
	}
	learner, err := newPartitionLearner(provider, source)
	if err != nil {
		t.Fatal(err)
	}
	defer learner.Close()
	pdp := &PartitionPDP{learner: learner}
	refresh := func() {
		t.Helper()
		if _, err := s.store.RefreshProviderAuthzProjection(ctx, provider); err != nil {
			t.Fatal(err)
		}
		if err := learner.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// Compare independent decision paths against literal expected scopes, not each other.
	check := func(action string, ids ...string) {
		t.Helper()
		pin := &slotPin{}
		var batch []AuthorizationCheck
		var want []bool
		for _, id := range []string{"a", "b", "c", "missing"} {
			allowed := slices.Contains(ids, id)
			req := ProjectionCheckRequest{OrganizationID: "owner", SubjectType: "user", SubjectID: "owner", ActionID: action, ResourceType: "doc", ResourceID: id}
			got, slot, err := learner.CheckProjectionPermission(ctx, req)
			if err != nil || got != allowed {
				t.Fatalf("projection %s/%s = %t, want %t: %v", action, id, got, allowed, err)
			}
			if err := pin.check(slot); err != nil {
				t.Fatal(err)
			}
			got, err = pdp.isActionAllowed(ctx, "owner", "owner", action, "doc", id, pin)
			if err != nil || got != allowed {
				t.Fatalf("PDP %s/%s = %t, want %t: %v", action, id, got, allowed, err)
			}
			batch = append(batch, AuthorizationCheck{Action: action, Resource: AuthorizationResource{ResourceType: "doc", ID: id}})
			want = append(want, allowed)
		}
		results, err := pdp.checkResourcesBatchPinned(ctx, "owner", "owner", batch, pin)
		if err != nil || !slices.Equal(results, want) {
			t.Fatalf("batch %s = %v, want %v: %v", action, results, want, err)
		}
		cap := HttpCapability{ActionID: &action, Resource: &HttpCapabilityResource{ResourceType: "doc"}, RecordScope: &HttpRecordScopePolicy{MaxIDs: 10}}
		scope, err := pdp.resolveRecordScopePinned(ctx, "owner", "owner", cap, pin)
		if err != nil {
			t.Fatal(err)
		}
		if scope.ContainerAllowed() || !slices.Equal(scope.SortedIDs(), ids) {
			t.Fatalf("scope %s = %v (container=%t), want %v", action, scope.SortedIDs(), scope.ContainerAllowed(), ids)
		}
	}
	refresh()
	// The learner must receive one row per binding and one per distinct role/action.
	for kind, want := range map[string]int{"role_binding": 3, "role_action": 3, "role_grant": 0} {
		rows, err := learner.Query(ctx, "local", "SELECT entry_key FROM provider_authz_projection WHERE entry_kind=?", kind)
		if err != nil || len(rows.Rows) != want {
			t.Fatalf("%s rows = %d, want %d: %v", kind, len(rows.Rows), want, err)
		}
	}
	check("docs.read", "a", "b")
	check("docs.list", "a", "b")
	check("docs.edit", "c")

	// Simulate a disabled projected action edge, not a missing binding.
	// Like other projection writers, rotate the marker in the same commit.
	if err := s.store.Transaction(ctx, []Statement{
		{SQL: "UPDATE provider_authz_projection SET allow=0 WHERE partition_id='docs' AND entry_kind='role_action' AND action_id='docs.list'"},
		{SQL: "UPDATE provider_authz_projection SET payload_json=json_set(payload_json, '$.revision', ?) WHERE partition_id='docs' AND entry_key='provider:docs'", Args: []any{requestID()}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := learner.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	check("docs.list")
	check("docs.read", "a", "b")

	// A shared role loses one action for both bindings, without losing its other action.
	exec("DELETE FROM role_actions WHERE role_id='reader' AND action_id='docs.read'")
	refresh()
	check("docs.read")
	check("docs.list", "a", "b")
	check("docs.edit", "c")

	// Removing one binding must not remove the shared role from its sibling.
	exec("UPDATE role_bindings SET state='disabled' WHERE id='a'")
	refresh()
	check("docs.list", "b")
	check("docs.edit", "c")
}
