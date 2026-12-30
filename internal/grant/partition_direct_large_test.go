package grant

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestDirectPartitionSnapshotSparseRowIDs(t *testing.T) {
	const n = 10037
	st := directSnapshotFixture(t, n)
	ctx := t.Context()
	// Leave gaps on both sides of a batch boundary. The other provider's
	// rows must never enter the result, and keys must not be sorted lexically.
	if _, err := st.Exec(ctx, "UPDATE provider_authz_projection SET partition_id='other' WHERE partition_id='sample' AND entry_key IN ('binding:0','binding:15','binding:16','binding:9999')"); err != nil {
		t.Fatal(err)
	}
	got, err := st.directPartitionSnapshot(ctx, "source", "sample")
	if err != nil || len(got.Rows) != n-4 {
		t.Fatalf("rows=%d err=%v", len(got.Rows), err)
	}
	j := 0
	for i := range n {
		switch i {
		case 0, 15, 16, 9999:
			continue
		}
		if got.Rows[j][0] != "sample" || got.Rows[j][1] != fmt.Sprintf("binding:%d", i) {
			t.Fatalf("wrong projection at position %d", j)
		}
		j++
	}
}

// Use GRANT_PARTITION_TIMING=1 to separate SQL from decode time. Each
// iteration waits for every provider reading concurrently on the same Store.
func BenchmarkDirectPartitionFanout(b *testing.B) {
	const n = 17216
	providers := []string{"sample", "second", "thirdx"}
	for _, wide := range []bool{false, true} {
		b.Run(fmt.Sprintf("wide=%t", wide), func(b *testing.B) {
			st := directSnapshotFixture(b, n)
			ctx := b.Context()
			if wide {
				if _, err := st.Exec(ctx, "UPDATE provider_authz_projection SET payload_json=? WHERE partition_id='sample'", `{"pad":"`+strings.Repeat("a", 520)+`"}`); err != nil {
					b.Fatal(err)
				}
			}
			for _, p := range providers[1:] {
				if _, err := st.Exec(ctx, `INSERT INTO provider_authz_projection
 SELECT ?,entry_key,entry_kind,organization_id,subject_type,subject_id,application_id,action_id,resource_type,resource_id,allow,valid_from,valid_until,payload_json
 FROM provider_authz_projection WHERE partition_id='sample' ORDER BY rowid`, p); err != nil {
					b.Fatal(err)
				}
			}
			for _, count := range []int{1, 3} {
				b.Run(fmt.Sprintf("providers=%d", count), func(b *testing.B) {
					for b.Loop() {
						var wg sync.WaitGroup
						for _, p := range providers[:count] {
							wg.Go(func() {
								snap, err := st.directPartitionSnapshot(ctx, "source", p)
								if err != nil || len(snap.Rows) != n {
									b.Errorf("%s rows=%d err=%v", p, len(snap.Rows), err)
								}
							})
						}
						wg.Wait()
					}
				})
			}
		})
	}
}
