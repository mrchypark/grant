package grant

import (
	"context"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

func TestSnapshotReuseHTTP(t *testing.T) {
	ctx, svc := serviceFixture(t)
	store := svc.store
	const id = "grant"
	exec := func(q string) { t.Helper(); lifecycleExec(t, ctx, svc, q) }
	exec("INSERT INTO organizations(id,name,created_at,updated_at) VALUES('receiver','Receiver','now','now')")
	if _, err := svc.CreateAgreementAuthorized(ctx, "owner", "owner", UpsertAgreementInput{ID: "contract", AgreementType: "contract", Title: "Test", Status: "active", GrantorOrganizationID: "owner", GranteeOrganizationID: "receiver"}); err != nil {
		t.Fatal(err)
	}
	exec("INSERT INTO role_actions(role_id,action_id) VALUES('isolated-role','organization.profile.read')")
	exec(`INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,agreement_id,state,created_by_user_id,created_at,updated_at)
 VALUES('gone','organization','receiver','receiver','grant','organization','owner','isolated-role','contract','active','owner','now','now')`)
	token := strings.Repeat("k", 32)
	reg, err := store.NewPartitionTokenRegistry(map[string]string{id: token})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(reg.Handler())
	defer srv.Close()
	learner, err := OpenPartitionLearner(PartitionLearnerConfig{Endpoint: srv.URL + "/partition", Token: token, ProviderID: id, LongPollWait: 30 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer learner.Close()
	syncAndCheck := func(want bool) uint64 {
		t.Helper()
		if err := learner.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		allowed, slot, err := learner.CheckProjectionPermission(ctx, ProjectionCheckRequest{OrganizationID: "receiver", SubjectType: "organization", SubjectID: "receiver", ActionID: "organization.profile.read", ResourceType: "organization", ResourceID: "owner"})
		if err != nil || allowed != want {
			t.Fatalf("allow=%v want=%v slot=%d err=%v", allowed, want, slot, err)
		}
		return slot
	}
	if _, err = store.RefreshProviderAuthzProjection(ctx, id); err != nil {
		t.Fatal(err)
	}
	first := syncAndCheck(true)
	if slot := syncAndCheck(true); slot != first {
		t.Fatal("unchanged slot", slot, first)
	}
	// A source-only deletion leaves a stale projected binding until the
	// agreement transaction removes the orphan and rotates the marker.
	exec("DELETE FROM role_bindings WHERE id='gone'")
	current, err := store.QueryRaw(ctx, ReadStrong, "SELECT 1")
	if err != nil || current.AppliedSlot <= first {
		t.Fatal("expected global advancement", err)
	}
	if slot := syncAndCheck(true); slot != current.AppliedSlot {
		t.Fatalf("got slot %d want observed %d", slot, current.AppliedSlot)
	}
	if _, err := reg.Update(map[string]string{id: token, "other": strings.Repeat("x", 32)}); err != nil {
		t.Fatal(err)
	}
	syncAndCheck(true)
	status := AgreementStatusTerminated
	if _, err := svc.PatchAgreementAuthorized(ctx, "owner", "owner", "contract", PatchAgreementInput{Status: &status}); err != nil {
		t.Fatal(err)
	}
	if slot := syncAndCheck(false); slot <= current.AppliedSlot {
		t.Fatal("no revocation advancement")
	}
	syncAndCheck(false)
}

func TestSnapshotReuseIsolation(t *testing.T) {
	ctx := t.Context()
	store := directSnapshotFixture(t, 10)
	_, src, err := store.buildPartitionSource("sample")
	if err != nil {
		t.Fatal(err)
	}
	read := func(wantReads int64) partition.Snapshot {
		t.Helper()
		tr := StartAuthTrace(ctx, "")
		snap, err := src(tr)
		if err != nil || AuthTraceStats(tr)["db_read"] != wantReads {
			t.Fatalf("reads=%v want=%d err=%v", AuthTraceStats(tr)["db_read"], wantReads, err)
		}
		return snap
	}
	exec := func(q string) {
		t.Helper()
		if _, err := store.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	// No marker at provisioning: never label an older snapshot with a later probe.
	if directSnapshotMarker(read(1)) != "" {
		t.Fatal("unexpected marker")
	}
	exec(`INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,subject_type,allow,payload_json)
 VALUES('sample','provider:sample','provider_status','normalized_v2',1,'{"revision":"one"}')`)
	first := read(1)
	if _, e := src(context.WithValue(ctx, pinnedReadKey{}, &pinnedRead{})); e == nil {
		t.Fatal("accepted pinned scope")
	}
	read(1)
	if directSnapshotMarker(first) != "one" {
		t.Fatal("cold read failed")
	}
	first.Columns[0] = "corrupt"
	first.Rows[0][0] = "corrupt"
	first.Rows[1] = nil
	second := read(1)
	want := copyDirectSnapshot(second)
	second.Rows[0][0] = "corrupt"
	second.Columns[0] = "corrupt"
	if next := read(1); next.Rows[0][0] != "sample" || next.Columns[0] != "partition_id" || !reflect.DeepEqual(next, want) {
		t.Fatal("shared backing slices")
	}
	exec(`UPDATE provider_authz_projection SET payload_json='{"revision":"two"}' WHERE entry_key='provider:sample'`)
	if directSnapshotMarker(read(2)) != "two" {
		t.Fatal("miss did not refresh")
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			v, e := src(ctx)
			if e != nil || directSnapshotMarker(v) != "two" {
				t.Error("concurrent read", e)
				return
			}
			v.Rows[0][0] = "changed"
		})
	}
	wg.Wait()
	exec("UPDATE provider_authz_projection SET payload_json=NULL WHERE entry_key='provider:sample'")
	if directSnapshotMarker(read(2)) != "" {
		t.Fatal("missing marker served old data")
	}
	read(1)
	exec(`UPDATE provider_authz_projection SET payload_json='{"revision":"three"}' WHERE entry_key='provider:sample'`)
	read(1)
	read(1)
	exec("ALTER TABLE provider_authz_projection RENAME TO unavailable_projection")
	if snap, e := src(ctx); e == nil || len(snap.Rows) > 0 {
		t.Fatal("probe failure returned cached data")
	}
}

func TestSnapshotReuseBounds(t *testing.T) {
	var last directSnapshotStamp
	for _, tc := range []struct {
		slot uint64
		rev  string
		ok   bool
	}{{0, "", false}, {9, "a", true}, {9, "a", true}, {9, "b", false}, {8, "a", false}, {10, "b", true}, {11, "", true}} {
		if (last.observe(tc.slot, tc.rev) == nil) != tc.ok {
			t.Fatal(tc)
		}
	}
	for _, raw := range []string{`{}`, `{"revision":" "}`, `{"revision":1}`, `{"revision":"x","revision":"y"}`, `{"Revision":"wrong"}`, `{"revision":"x","Revision":"y"}`, `{"revision":"x"`} {
		if directMarker(raw) != "" {
			t.Fatal("accepted invalid revision")
		}
	}
	s := partition.Snapshot{SourceID: "source", Partition: "p", Slot: 1}
	var cache directSnapshotCache
	for i := range 250 {
		key := directSnapshotKey{"source", fmt.Sprint(i)}
		s.Partition = key.provider
		if _, err := cache.record(key, directSnapshotStamp{1, "rev"}, &s, 1024); err != nil {
			t.Fatal(err)
		}
		if len(cache.entries) > directSnapshotCapacity || cache.bytes > directSnapshotBudget {
			t.Fatal("retained snapshot budget exceeded")
		}
	}
	if cache.get(directSnapshotKey{"other", "249"}).revision != "" || cache.get(directSnapshotKey{"source", "0"}).revision != "" {
		t.Fatal("cross-source reuse or stale retention")
	}
	k := directSnapshotKey{"source", "large"}
	if kept, err := cache.record(k, directSnapshotStamp{1, "rev"}, &s, directSnapshotBudget); kept || err != nil || cache.bytes != 127*1024 {
		t.Fatal("large entry displaced small providers", err)
	}
	if _, err := cache.record(k, directSnapshotStamp{2, "rev"}, nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.record(k, directSnapshotStamp{1, "rev"}, nil, 0); err == nil {
		t.Fatal("reload rollback")
	}
	if _, err := cache.record(k, directSnapshotStamp{2, "other"}, nil, 0); err == nil {
		t.Fatal("reload slot conflict")
	}
}

func BenchmarkSnapshotReuse(b *testing.B) {
	ctx := b.Context()
	store := directSnapshotFixture(b, 10000)
	if _, err := store.Exec(ctx, `INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,subject_type,allow,payload_json)
 VALUES('sample','provider:sample','provider_status','normalized_v2',1,'{"revision":"one"}')`); err != nil {
		b.Fatal(err)
	}
	for _, mode := range []string{"full", "reuse"} {
		b.Run(mode, func(b *testing.B) {
			src := store.reusablePartitionSource("source", "sample")
			if mode == "full" {
				src = func(ctx context.Context) (partition.Snapshot, error) {
					return store.directPartitionSnapshot(ctx, "source", "sample")
				}
			}
			if _, err := src(ctx); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				s, err := src(ctx)
				if err != nil || len(s.Rows) != 10001 {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSnapshotReuseProviderRotation(t *testing.T) {
	// 15 small providers and 3 large, 105,000 synthetic rows per round.
	var c directSnapshotCache
	row := []any{"sample", "binding:10000", "role_binding", "org", "user", "user-116", nil, "reader", "plant", "plant-300", int64(1), nil, nil, strings.Repeat("p", 90)}
	var total int
	for round := 1; round <= 3; round++ {
		for i := range 18 {
			n := 1000
			if i < 3 {
				n = 30000
			}
			k := directSnapshotKey{"source", fmt.Sprint(i)}
			if round > 1 && i >= 3 && c.get(k).size == 0 {
				t.Fatal("lost stable small provider", i)
			}
			snap := partition.Snapshot{SourceID: k.source, Partition: k.provider, Slot: uint64(round), Columns: make([]string, len(row)), Rows: make([][]any, n)}
			for j := range snap.Rows {
				snap.Rows[j] = row
			}
			size := directSnapshotBytes(snap)
			if round == 1 {
				total += size
			}
			if _, err := c.record(k, directSnapshotStamp{snap.Slot, "one"}, &snap, size); err != nil {
				t.Fatal(err)
			}
			if c.bytes > directSnapshotBudget {
				t.Fatal("size cap exceeded")
			}
		}
	}
	t.Logf("synthetic bytes: all=%d retained=%d budget=%d", total, c.bytes, directSnapshotBudget)
}

func TestSnapshotReuseDuplicateStatus(t *testing.T) {
	row := []any{"p", "provider:p", "provider_status", nil, "normalized_v2", nil, nil, nil, nil, nil, int64(1), nil, nil, `{"revision":"x"}`}
	if directSnapshotMarker(partition.Snapshot{Partition: "p", Rows: [][]any{row, row}}) != "" {
		t.Fatal("duplicate status")
	}
}
