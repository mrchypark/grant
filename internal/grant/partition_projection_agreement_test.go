package grant

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAgreementProjectionLifecycle(t *testing.T) {
	ctx, s := serviceFixture(t)
	// Seed a pre-existing reference to exercise POST as well as reactivation.
	// No provider refresh should be needed for any of the mutations below.
	if err := s.store.Transaction(ctx, []Statement{
		{SQL: "INSERT INTO organizations(id,name,created_at,updated_at) VALUES('receiver','Receiver','t','t')"},
		{SQL: "INSERT INTO role_actions(role_id,action_id) VALUES('contract-role','organization.profile.read')"},
		{SQL: `INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,
			resource_type,resource_id,role_id,agreement_id,state,created_by_user_id,created_at,updated_at) VALUES
			('bound','organization','receiver','receiver','grant','organization','owner','contract-role','contract','active','owner','t','t'),
			('cold','organization','receiver','receiver','cold','organization','owner','contract-role','contract','active','owner','t','t')`},
		{SQL: `INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,subject_type,allow,payload_json)
			VALUES('other','provider:other','provider_status','normalized_v2',1,'{"revision":"original"}')`},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.RefreshProviderAuthzProjection(ctx, "grant"); err != nil {
		t.Fatal(err)
	}
	scalar := func(query string) any {
		t.Helper()
		rows, err := s.store.Query(ctx, ReadStrong, "SELECT "+query)
		if err != nil || len(rows) != 1 || len(rows[0]) != 1 {
			t.Fatalf("%s: %v %v", query, rows, err)
		}
		for _, v := range rows[0] {
			return v
		}
		return nil
	}
	const revision = `json_extract(payload_json,'$.revision') FROM provider_authz_projection WHERE partition_id='grant' AND entry_key='provider:grant'`
	prev := scalar(revision)
	check := func(active bool, start, end any) {
		t.Helper()
		next, _ := scalar(revision).(string)
		if next == "" || next == prev {
			t.Fatal("missing or unchanged revision", next)
		}
		prev = next
		if scalar(`json_extract(payload_json,'$.revision') FROM provider_authz_projection WHERE partition_id='other'`) != "original" ||
			scalar("count(*) FROM provider_authz_projection WHERE partition_id='cold'") != int64(0) {
			t.Fatal("unrelated or uninitialized partition changed")
		}
		const binding = " FROM provider_authz_projection WHERE partition_id='grant' AND entry_key='binding:bound'"
		want := int64(0)
		if active {
			want = 1
			if scalar("valid_from"+binding) != start || scalar("valid_until"+binding) != end {
				t.Fatal("incorrect agreement window")
			}
		}
		if scalar("count(*)"+binding) != want ||
			scalar("count(*) FROM provider_authz_projection WHERE partition_id='grant' AND entry_kind='role_action' AND application_id='contract-role' AND action_id='organization.profile.read'") != want {
			t.Fatal("binding/action mismatch", active)
		}
	}
	in := UpsertAgreementInput{ID: "contract", AgreementType: "contract", Title: "Terms", Status: "active", GrantorOrganizationID: "owner", GranteeOrganizationID: "receiver"}
	if _, err := s.CreateAgreementAuthorized(ctx, "owner", "owner", in); err != nil {
		t.Fatal(err)
	}
	check(true, nil, nil)
	start, end := "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"
	in.StartsAt, in.EndsAt = &start, &end
	a, err := s.UpdateAgreementAuthorized(ctx, "owner", "owner", in.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	check(true, *a.StartsAt, *a.EndsAt)
	in.Title = "Updated terms"
	if _, err = s.UpdateAgreementAuthorized(ctx, "owner", "owner", in.ID, in); err != nil {
		t.Fatal(err)
	}
	if scalar(revision) != prev {
		t.Fatal("metadata-only replacement invalidated the projection")
	}
	patch := func(p PatchAgreementInput) {
		t.Helper()
		if _, err := s.PatchAgreementAuthorized(ctx, "owner", "owner", in.ID, p); err != nil {
			t.Fatal(err)
		}
	}
	patch(PatchAgreementInput{EndsAt: PatchText{Present: true}})
	check(true, *a.StartsAt, nil)
	terminated := "terminated"
	patch(PatchAgreementInput{Status: &terminated})
	check(false, nil, nil)
	patch(PatchAgreementInput{Status: &in.Status})
	check(true, *a.StartsAt, nil)
	in.Status = terminated
	if _, err = s.UpdateAgreementAuthorized(ctx, "owner", "owner", in.ID, in); err != nil {
		t.Fatal(err)
	}
	check(false, nil, nil)

	// Force the binding insert to fail after the revision and agreement writes.
	if err = s.store.Transaction(ctx, []Statement{{SQL: `INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,allow)
		VALUES('grant','binding:bound','collision',0)`}}); err != nil {
		t.Fatal(err)
	}
	active := "active"
	if _, err = s.PatchAgreementAuthorized(ctx, "owner", "owner", in.ID, PatchAgreementInput{Status: &active}); err == nil {
		t.Fatal("projection collision did not abort agreement update")
	}
	if scalar("status FROM agreements WHERE id='contract'") != terminated || scalar(revision) != prev {
		t.Fatal("agreement or revision escaped transaction rollback")
	}
}

func TestAgreementProjectionManyRoles(t *testing.T) {
	ctx, s := serviceFixture(t)
	lifecycleExec(t, ctx, s, "INSERT INTO organizations(id,name,created_at,updated_at) VALUES('receiver','Receiver','t','t')")
	in := UpsertAgreementInput{ID: "many", AgreementType: "contract", Title: "Terms", Status: "active", GrantorOrganizationID: "owner", GranteeOrganizationID: "receiver"}
	if _, err := s.CreateAgreementAuthorized(ctx, "owner", "owner", in); err != nil {
		t.Fatal(err)
	}
	const digits = "(SELECT 0 n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9)"
	lifecycleExec(t, ctx, s, `INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,agreement_id,state,created_by_user_id,created_at,updated_at)
		SELECT 'b'||a.n||b.n||c.n||d.n,'organization','receiver','receiver','grant','organization','owner',
			'bulk'||a.n||b.n||c.n||d.n,'many','active','owner','t','t'
		FROM `+digits+" a CROSS JOIN "+digits+" b CROSS JOIN "+digits+" c CROSS JOIN "+digits+" d")
	lifecycleExec(t, ctx, s, "INSERT INTO role_actions(role_id,action_id) SELECT role_id,'organization.profile.read' FROM role_bindings WHERE agreement_id='many'")
	// One role survives termination through an independent binding.
	lifecycleExec(t, ctx, s, `INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at)
		VALUES('shared','organization','receiver','receiver','grant','organization','receiver','bulk0000','active','owner','t','t')`)
	if _, err := s.store.RefreshProviderAuthzProjection(ctx, "grant"); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"terminated", "active"} {
		start := time.Now()
		if _, err := s.PatchAgreementAuthorized(ctx, "owner", "owner", in.ID, PatchAgreementInput{Status: &status}); err != nil {
			t.Fatal(err)
		}
		t.Logf("10,000 roles: %s PATCH %s", status, time.Since(start))
		want := 1
		if status == "active" {
			want = 10000
		}
		if lifecycleCount(t, ctx, s, `SELECT count(*) FROM provider_authz_projection WHERE partition_id='grant' AND entry_kind='role_action'
			AND application_id LIKE 'bulk%' HAVING count(*)=?`, want) != 1 {
			t.Fatal("wrong number of projected actions", status)
		}
	}
}

func TestAgreementProjectionStaleBindings(t *testing.T) {
	for _, id := range []string{"", "   "} {
		if len(agreementProjectionStatements(id, AgreementStatusTerminated)) != 0 {
			t.Fatal("empty agreement must not target unconditional grants")
		}
	}
	ctx, s := serviceFixture(t)
	lifecycleExec(t, ctx, s, "INSERT INTO organizations(id,name,created_at,updated_at) VALUES('receiver','Receiver','t','t')")
	in := UpsertAgreementInput{ID: "stale", AgreementType: "contract", Title: "Terms", Status: "active", GrantorOrganizationID: "owner", GranteeOrganizationID: "receiver"}
	if _, err := s.CreateAgreementAuthorized(ctx, "owner", "owner", in); err != nil {
		t.Fatal(err)
	}
	lifecycleExec(t, ctx, s, `INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,agreement_id,state,created_by_user_id,created_at,updated_at)
		VALUES('gone','organization','receiver','receiver','grant','organization','owner','old-role','stale','active','owner','t','t'),
		      ('disabled','organization','receiver','receiver','grant','organization','owner','other-role','stale','active','owner','t','t'),
		      ('keep','organization','receiver','receiver','grant','organization','receiver','other-role',NULL,'active','owner','t','t')`)
	lifecycleExec(t, ctx, s, "INSERT INTO role_actions(role_id,action_id) VALUES('old-role','organization.profile.read'),('other-role','organization.profile.read')")
	if _, err := s.store.RefreshProviderAuthzProjection(ctx, "grant"); err != nil {
		t.Fatal(err)
	}
	const revision = "SELECT json_extract(payload_json,'$.revision') AS rev FROM provider_authz_projection WHERE partition_id='grant' AND entry_kind='provider_status'"
	before, err := s.store.Query(ctx, ReadStrong, revision)
	if err != nil || len(before) != 1 {
		t.Fatal(before, err)
	}
	// The expression index must match escaped JSON and must not interpret
	// a substring or a matching binding ID as an agreement match.
	lifecycleExec(t, ctx, s, `UPDATE provider_authz_projection SET payload_json='{"agreementId":"st\u0061le","bindingId":"gone","roleId":"old-role"}'
		WHERE partition_id='grant' AND entry_key='binding:gone'`)
	lifecycleExec(t, ctx, s, `INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,application_id,allow,payload_json) VALUES
		('grant','binding:stale','role_binding','independent',1,'{"agreementId":"stale-2","bindingId":"stale"}'),
		('cold','binding:cold','role_binding','old-role',1,'{"agreementId":"stale"}')`)
	// Simulate two successful source mutations whose projection refresh failed.
	lifecycleExec(t, ctx, s, "DELETE FROM role_bindings WHERE id='gone'")
	lifecycleExec(t, ctx, s, "UPDATE role_bindings SET state='inactive' WHERE id='disabled'")
	status := "terminated"
	if _, err := s.PatchAgreementAuthorized(ctx, "owner", "owner", in.ID, PatchAgreementInput{Status: &status}); err != nil {
		t.Fatal(err)
	}
	after, err := s.store.Query(ctx, ReadStrong, revision)
	if err != nil || len(after) != 1 || after[0]["rev"] == before[0]["rev"] {
		t.Fatal("stale-only provider revision not rotated", err)
	}
	const rows = "SELECT 1 FROM provider_authz_projection WHERE partition_id='grant' AND "
	if lifecycleCount(t, ctx, s, "SELECT 1 FROM provider_authz_projection WHERE entry_key IN ('binding:stale','binding:cold') AND entry_kind='role_binding'") != 2 {
		t.Fatal("unrelated or uninitialized binding removed")
	}
	if lifecycleCount(t, ctx, s, rows+"(entry_key IN ('binding:gone','binding:disabled') OR application_id='old-role')") != 0 ||
		lifecycleCount(t, ctx, s, rows+"application_id='other-role' AND (entry_key='binding:keep' OR entry_kind='role_action')") != 2 {
		t.Fatal("stale grant survived or independent role lost")
	}
}

// GRANT_TEST_AGREEMENT_347K=1 runs a physical-row stress check (not a
// count of logical binding/action combinations or an HTTP propagation test).
func TestAgreementProjection347K(t *testing.T) {
	if os.Getenv("GRANT_TEST_AGREEMENT_347K") != "1" {
		t.Skip("opt-in 347,000 projected bindings")
	}
	t.Run("shared", func(t *testing.T) { runAgreementProjection347K(t, false) })
	t.Run("orphans", func(t *testing.T) { runAgreementProjection347K(t, true) })
}

func runAgreementProjection347K(t *testing.T, orphans bool) {
	ctx, s := serviceFixture(t)
	lifecycleExec(t, ctx, s, "INSERT INTO organizations(id,name,created_at,updated_at) VALUES('receiver','Receiver','t','t')")
	in := UpsertAgreementInput{ID: "stale", AgreementType: "contract", Title: "Terms", Status: "active", GrantorOrganizationID: "owner", GranteeOrganizationID: "receiver"}
	if _, err := s.CreateAgreementAuthorized(ctx, "owner", "owner", in); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.RefreshProviderAuthzProjection(ctx, "grant"); err != nil {
		t.Fatal(err)
	}
	const digits = "(SELECT 0 n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9)"
	for i := range 35 {
		n := 10000
		if i == 34 {
			n = 7000
		}
		lifecycleExec(t, ctx, s, `INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,application_id,allow,payload_json)
			SELECT 'grant','binding:'||?||':'||k,'role_binding','r',1,
				json_object('bindingId',k,'roleId','r','agreementId',CASE WHEN k%100=0 THEN 'stale' ELSE 'other' END)
			FROM (SELECT a.n*1000+b.n*100+c.n*10+d.n AS k FROM `+digits+" a CROSS JOIN "+digits+" b CROSS JOIN "+digits+" c CROSS JOIN "+digits+" d) WHERE k<?", i, n)
	}
	if orphans {
		// Make all stale bindings point to distinct otherwise unused roles.
		lifecycleExec(t, ctx, s, `UPDATE provider_authz_projection SET application_id=entry_key,
			payload_json=json_set(payload_json,'$.roleId',entry_key)
			WHERE entry_kind='role_binding' AND json_extract(payload_json,'$.agreementId')='stale'`)
		lifecycleExec(t, ctx, s, `INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,application_id,action_id,allow)
			SELECT partition_id,'role_action:' || json_array(application_id,'read'),'role_action',application_id,'read',1
			FROM provider_authz_projection WHERE entry_kind='role_binding' AND application_id=entry_key`)
	}
	const count = "SELECT count(*) FROM provider_authz_projection WHERE partition_id='grant' AND entry_key LIKE 'binding:%:%' AND entry_kind='role_binding' HAVING count(*)=?"
	if lifecycleCount(t, ctx, s, count, 347000) != 1 {
		t.Fatal("wrong stress fixture size")
	}
	const orphanCount = "SELECT count(*) FROM provider_authz_projection WHERE entry_kind='role_action' AND application_id LIKE 'binding:%:%' HAVING count(*)=?"
	if orphans && lifecycleCount(t, ctx, s, orphanCount, 3470) != 1 {
		t.Fatal("missing orphan fixture")
	}
	// Fixed-size staggered burst rather than a closed loop: a slower writer must not
	// change the number of samples. Include the complete strong SQL read on the producer.
	const readers = 32
	type sample struct {
		start time.Time
		wait  time.Duration
		err   error
	}
	samples := make(chan sample, readers)
	begin := make(chan struct{})
	for i := range readers {
		go func() {
			<-begin
			time.Sleep(time.Duration(5+i) * time.Millisecond)
			start := time.Now()
			_, err := s.store.QueryRaw(ctx, ReadStrong, `SELECT json_extract(payload_json,'$.revision') FROM provider_authz_projection WHERE partition_id=? AND entry_key=? AND entry_kind=? AND subject_type=?`, "grant", "provider:grant", "provider_status", "normalized_v2")
			samples <- sample{start, time.Since(start), err}
		}()
	}
	status := "terminated"
	start := time.Now()
	close(begin)
	_, writeErr := s.PatchAgreementAuthorized(ctx, "owner", "owner", in.ID, PatchAgreementInput{Status: &status})
	end := time.Now()
	var waits []time.Duration
	for range readers {
		measurement := <-samples
		if measurement.err != nil {
			t.Error(measurement.err)
		}
		if measurement.start.Before(end) {
			waits = append(waits, measurement.wait)
		}
	}
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	if len(waits) != readers {
		t.Fatalf("only %d/%d reads started during PATCH", len(waits), readers)
	}
	slices.Sort(waits)
	t.Logf("347,000 projected bindings, 3,470 stale: termination PATCH %s; %d producer reads p95 %s", end.Sub(start), readers, waits[(95*readers+99)/100-1])
	if orphans && lifecycleCount(t, ctx, s, orphanCount, 0) != 1 {
		t.Fatal("orphan actions survived termination")
	}
	if lifecycleCount(t, ctx, s, count, 343530) != 1 ||
		lifecycleCount(t, ctx, s, "SELECT 1 FROM provider_authz_projection WHERE entry_kind LIKE 'replacing:%' OR (entry_kind='role_binding' AND json_extract(payload_json,'$.agreementId')='stale') LIMIT 1") != 0 {
		t.Fatal("incorrect number of retained rows")
	}
}

func TestAgreementProjectionInactiveSkipsRestoration(t *testing.T) {
	for _, status := range []string{AgreementStatusDraft, AgreementStatusExpired, AgreementStatusTerminated} {
		stmts := agreementProjectionStatements("contract", status)
		if len(stmts) == 0 {
			t.Fatal("missing cleanup", status)
		}
		for _, stmt := range stmts {
			if strings.Contains(strings.ToUpper(stmt.SQL), "INSERT") {
				t.Fatalf("%s should not restore grants: %s", status, stmt.SQL)
			}
		}
	}
}

func TestAgreementProjectionBoundsGuardRejectsConcurrentReactivation(t *testing.T) {
	ctx, s := serviceFixture(t)
	lifecycleExec(t, ctx, s, "INSERT INTO organizations(id,name,created_at,updated_at) VALUES('receiver','Receiver','t','t')")
	a, err := s.CreateAgreementAuthorized(ctx, "owner", "owner", UpsertAgreementInput{ID: "expired", AgreementType: "contract", Title: "Terms", Status: "expired", GrantorOrganizationID: "owner", GranteeOrganizationID: "receiver"})
	if err != nil {
		t.Fatal(err)
	}
	active := "active"
	if _, err = s.PatchAgreementAuthorized(ctx, "owner", "owner", a.ID, PatchAgreementInput{Status: &active}); err != nil {
		t.Fatal(err)
	}
	// A bounds-only writer must not run the removal-only plan after reactivation.
	if err = s.store.Transaction(ctx, []Statement{agreementBoundsGuard(a)}); err == nil {
		t.Fatal("stale inactive status accepted after reactivation")
	}
}
