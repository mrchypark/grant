package grant

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Count physical projection rows, not expanded role/action combinations.
func directSnapshotFixture(t testing.TB, n int) *Store {
	t.Helper()
	ctx := t.Context()
	st, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := st.EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}
	const digits = "(SELECT 0 n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9)"
	for i := 0; i < n; i += 10000 {
		_, err = st.Exec(ctx, `INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,organization_id,subject_type,subject_id,application_id,resource_type,resource_id,allow,payload_json)
 SELECT 'sample','binding:'||k,'role_binding','org','user','user-'||(k%116),'reader','plant','plant-'||(k%300),1,
 json_object('bindingId','binding-'||k,'roleId','reader','agreementId','agreement-'||(k%116))
 FROM (SELECT ?+a.n*1000+b.n*100+c.n*10+d.n AS k FROM `+digits+" a CROSS JOIN "+digits+" b CROSS JOIN "+digits+" c CROSS JOIN "+digits+" d) WHERE k<? ORDER BY k", i, n)
		if err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func BenchmarkDirectPartitionSnapshot(b *testing.B) {
	for _, n := range []int{10000, 50000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			st := directSnapshotFixture(b, n)
			for b.Loop() {
				snap, err := st.directPartitionSnapshot(b.Context(), "source", "sample")
				if err != nil || len(snap.Rows) != n {
					b.Fatalf("rows=%d err=%v", len(snap.Rows), err)
				}
			}
		})
	}
}

func TestDirectPartitionSnapshotSwitch(t *testing.T) {
	ctx := t.Context()
	st := directSnapshotFixture(t, 10000)
	exec := func(sql string) {
		t.Helper()
		if _, err := st.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	empty, err := st.directPartitionSnapshot(ctx, "source", "Sample")
	if err != nil || len(empty.Rows) != 0 {
		t.Fatalf("other partition: rows=%d err=%v", len(empty.Rows), err)
	}
	if _, err := st.Exec(ctx, "UPDATE provider_authz_projection SET allow=0,payload_json=? WHERE partition_id=? AND entry_key=?", `{"text":"한글 & quoted"}`, "sample", "binding:0"); err != nil {
		t.Fatal(err)
	}
	small, err := st.directPartitionSnapshot(ctx, "source", "sample")
	if err != nil || len(small.Rows) != 10000 {
		t.Fatalf("small: rows=%d err=%v", len(small.Rows), err)
	}
	if small.SourceID != "source" || small.Partition != "sample" || small.Table != AuthzProjectionTable || len(small.Columns) != 14 || small.Rows[0][10] != int64(0) || small.Rows[0][13] != `{"text":"한글 & quoted"}` || small.Rows[0][11] != nil {
		t.Fatal("snapshot metadata or values changed")
	}
	exec("INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,allow) VALUES('Sample','other','role_binding',1),('sample','a-last','role_binding',1)")
	large, err := st.directPartitionSnapshot(ctx, "source", "sample")
	if err != nil || len(large.Rows) != 10001 {
		t.Fatalf("large: rows=%d err=%v", len(large.Rows), err)
	}
	if large.Slot <= small.Slot || !reflect.DeepEqual(large.Rows[:10000], small.Rows) || large.Rows[10000][1] != "a-last" || large.Rows[10000][10] != int64(1) {
		t.Fatal("fallback lost slot, values or rowid order")
	}
	exec("DELETE FROM provider_authz_projection WHERE partition_id='sample' AND entry_key='binding:1'")
	next, err := st.directPartitionSnapshot(ctx, "source", "sample")
	if err != nil || next.Slot <= large.Slot || len(next.Rows) != 10000 || !reflect.DeepEqual(next.Rows[1:], large.Rows[2:]) {
		t.Fatalf("post-delete snapshot: rows=%d err=%v", len(next.Rows), err)
	}
}

func TestDirectPartitionSnapshotRejectsInvalid(t *testing.T) {
	ctx := t.Context()
	st := directSnapshotFixture(t, 16)
	for _, tc := range []struct {
		sql, want string
		args      []any
	}{
		{"UPDATE provider_authz_projection SET allow=2 WHERE partition_id='sample'", "invalid projection row", nil},
		{"UPDATE provider_authz_projection SET allow=1,payload_json=? WHERE partition_id='sample'", "oversized projection aggregate", []any{`{"v":"` + strings.Repeat("x", 66000) + `"}`}},
	} {
		if _, err := st.Exec(ctx, tc.sql, tc.args...); err != nil {
			t.Fatal(err)
		}
		snap, err := st.directPartitionSnapshot(ctx, "source", "sample")
		if err == nil || !strings.Contains(err.Error(), tc.want) || len(snap.Rows) != 0 {
			t.Fatalf("expected %s, got %d rows, err=%v", tc.want, len(snap.Rows), err)
		}
	}
}

func TestDirectPartitionSnapshotRowCap(t *testing.T) {
	if testing.Short() {
		t.Skip("large partition")
	}
	st := directSnapshotFixture(t, partitionMaxRows+1)
	if _, err := st.Exec(t.Context(), "UPDATE provider_authz_projection SET payload_json=NULL WHERE partition_id='sample'"); err != nil {
		t.Fatal(err)
	}
	snap, err := st.directPartitionSnapshot(t.Context(), "source", "sample")
	if err == nil || !strings.Contains(err.Error(), "partition exceeds") || len(snap.Rows) != 0 {
		t.Fatalf("over cap: rows=%d err=%v", len(snap.Rows), err)
	}
}

// Individual SDK rows cost more than their payload. This fits grouped but
// trips the 16 MiB result limit when sent as 10,000 separate SQL rows.
func TestDirectPartitionSnapshotWide(t *testing.T) {
	if testing.Short() {
		t.Skip("wide partition")
	}
	st := directSnapshotFixture(t, 10000)
	ctx := t.Context()
	payload := `{"v":"` + strings.Repeat("x", 1480) + `"}`
	if _, err := st.Exec(ctx, "UPDATE provider_authz_projection SET payload_json=? WHERE partition_id='sample'", payload); err != nil {
		t.Fatal(err)
	}
	snap, err := st.directPartitionSnapshot(ctx, "source", "sample")
	if err != nil || len(snap.Rows) != 10000 {
		t.Fatalf("wide: rows=%d err=%v", len(snap.Rows), err)
	}
	for i, row := range snap.Rows {
		if row[13] != payload || row[1] != fmt.Sprintf("binding:%d", i) {
			t.Fatalf("wide row %d changed", i)
		}
	}
}
