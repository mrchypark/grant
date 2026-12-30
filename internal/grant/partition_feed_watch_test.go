package grant

import (
	"context"
	"fmt"
	"maps"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

func TestPartitionWatcher18Providers(t *testing.T) {
	ctx, svc := serviceFixture(t)
	store := svc.store
	store.feedScopes = make(map[string]partition.Scope)
	var inserts []Statement
	for i := range 18 {
		id := fmt.Sprintf("provider-%02d", i)
		store.feedScopes[id] = partition.Scope{Partition: id, Table: AuthzProjectionTable}
		inserts = append(inserts, Statement{SQL: `INSERT INTO provider_authz_projection
			(partition_id,entry_key,entry_kind,subject_type,allow,payload_json)
			VALUES(?,?,'provider_status','normalized_v2',1,'{"revision":"initial"}')`, Args: []any{id, "provider:" + id}})
	}
	if err := store.Transaction(ctx, inserts); err != nil {
		t.Fatal(err)
	}
	var tracker feedRevisionTracker
	step := func() map[string]uint64 {
		t.Helper()
		calls := 0
		wakes := map[string]uint64{}
		tracker.wake(ctx, tracker.slot+1, func(ctx context.Context) feedRevisionTracker {
			calls++
			return store.readFeedRevisions(ctx)
		}, store.partitionWatchScopes, func(sc partition.Scope, slot uint64) {
			if wakes[sc.Partition] != 0 {
				t.Fatal("duplicate wake")
			}
			wakes[sc.Partition] = slot
		})
		if calls != 1 {
			t.Fatalf("status reads=%d", calls)
		}
		return wakes
	}
	if len(step()) != 18 || tracker.slot == 0 {
		t.Fatal("missing initial baseline")
	}
	lifecycleExec(t, ctx, svc, `UPDATE provider_authz_projection SET payload_json='{"revision":"changed"}' WHERE partition_id IN ('provider-01','provider-13')`)
	got := step()
	if !maps.Equal(got, map[string]uint64{"provider-01": tracker.slot, "provider-13": tracker.slot}) {
		t.Fatalf("changed hints=%v", got)
	}
	t.Logf("18 scopes, 2 changed: %d hints, 16 unaffected wakes avoided", len(got))
	lifecycleExec(t, ctx, svc, `DELETE FROM provider_authz_projection WHERE partition_id='provider-13'`)
	if got := step(); !maps.Equal(got, map[string]uint64{"provider-13": tracker.slot}) {
		t.Fatalf("removed hints=%v", got)
	}
	lifecycleExec(t, ctx, svc, `UPDATE provider_authz_projection SET payload_json='{}' WHERE partition_id='provider-01'`)
	if len(step()) != 18 || tracker.revisions != nil {
		t.Fatal("missing revision must broadcast and reset")
	}
}

func TestPartitionWatcherReadAhead(t *testing.T) {
	scopes := func() []partition.Scope { return []partition.Scope{{Partition: "a"}, {Partition: "b"}} }
	var last feedRevisionTracker
	step := func(event, slot uint64, revisions map[string]string, want map[string]uint64) {
		t.Helper()
		got := map[string]uint64{}
		last.wake(t.Context(), event, func(context.Context) feedRevisionTracker {
			return feedRevisionTracker{slot, revisions}
		}, scopes, func(sc partition.Scope, s uint64) { got[sc.Partition] = s })
		if !maps.Equal(got, want) {
			t.Fatalf("event %d snapshot %d: got %v want %v", event, slot, got, want)
		}
	}
	first := map[string]string{"a": "a1", "b": "b1"}
	second := map[string]string{"a": "a1", "b": "b2"}
	step(1, 1, first, map[string]uint64{"a": 1, "b": 1})
	step(2, 4, second, map[string]uint64{"b": 4})
	step(4, 4, second, nil)                               // Already notified at 4, not 2.
	step(5, 5, second, map[string]uint64{"a": 5, "b": 5}) // Unexplained event.
	step(6, 5, second, map[string]uint64{"a": 6, "b": 6})
	step(7, 7, first, map[string]uint64{"a": 7, "b": 7})
	step(8, 0, nil, map[string]uint64{"a": 8, "b": 8})
	step(9, 9, second, map[string]uint64{"a": 9, "b": 9})
	step(9, 9, first, map[string]uint64{"a": 9, "b": 9}) // Same slot, conflicting revisions.
	step(9, 11, first, nil)
	step(11, 11, first, map[string]uint64{"a": 11, "b": 11}) // Duplicate did not swallow event 11.
}

func TestPartitionWatcherCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, shutdown := range []bool{false, true} {
			ctx, cancel := context.WithCancel(t.Context())
			var tracker feedRevisionTracker
			done := make(chan struct{})
			wakes := 0
			go func() {
				defer close(done)
				tracker.wake(ctx, 7, func(ctx context.Context) feedRevisionTracker {
					<-ctx.Done()
					return feedRevisionTracker{}
				}, func() []partition.Scope { return []partition.Scope{{Partition: "a"}} }, func(partition.Scope, uint64) { wakes++ })
			}()
			synctest.Wait()
			if shutdown {
				cancel()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("watcher did not stop")
			}
			cancel()
			if (shutdown && wakes != 0) || (!shutdown && wakes != 1) {
				t.Fatalf("shutdown=%t wakes=%d", shutdown, wakes)
			}
		}
	})
}
