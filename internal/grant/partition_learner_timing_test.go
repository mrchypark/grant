package grant

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

func TestPartitionLearnerRemoteTiming(t *testing.T) {
	t.Setenv("GRANT_PARTITION_TIMING", "1")
	_, handler := seedLineageVoter(t, "timing-voter", "doc-1")
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	for _, wait := range []time.Duration{0, 100 * time.Millisecond} {
		t.Run(wait.String(), func(t *testing.T) {
			ctx := t.Context()
			l, err := OpenPartitionLearner(PartitionLearnerConfig{
				ProviderID: "compos", Token: strings.Repeat("k", 32),
				Endpoint: srv.URL + "/partition", LongPollWait: wait,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			// Inspect the per-attempt timestamps without replacing process stderr.
			for i := range 2 {
				if i == 1 {
					if err := l.Rebaseline(ctx); err != nil {
						t.Fatal(err)
					}
				}
				start := time.Now()
				timing, err := l.syncPartitionSnapshot(ctx, l.currentLearner())
				if err != nil {
					t.Fatal(err)
				}
				status := l.Status()
				if !timing.matches(status.SourceID, status.AppliedSlot) || timing.start.Before(start) ||
					timing.received.Before(timing.start) || timing.installed.Before(timing.received) || timing.rows == 0 {
					t.Fatalf("attempt %d: unexpected source timing %+v", i, timing)
				}
				if err := l.publishTimedPartitionView(ctx, timing); err != nil {
					t.Fatal(err)
				}
				view := l.installed.Load()
				if view == nil || !timing.matches(view.source, view.slot) || view.syncedAt.Before(timing.installed) {
					t.Fatal("validated pointer not published after installation")
				}
				before := calls.Load()
				ok, _, err := l.CheckProjectionPermission(ctx, ProjectionCheckRequest{
					OrganizationID: "org-1", SubjectID: "alice", ActionID: "compos.doc.read", ResourceType: "doc", ResourceID: "doc-1",
				})
				if err != nil || !ok || calls.Load() != before {
					t.Fatalf("local decision allowed=%t err=%v source calls=%d", ok, err, calls.Load()-before)
				}
			}
		})
	}
}

func TestPartitionLearnerTimingDisabled(t *testing.T) {
	t.Setenv("GRANT_PARTITION_TIMING", "0")
	l, err := newPartitionLearner("docs", func(ctx context.Context) (partition.Snapshot, error) {
		if ctx.Value(partitionSyncTimingKey{}) != nil {
			t.Error("disabled timing still attached context state")
		}
		return localPermissionSnapshot(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := l.Rebaseline(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !l.IsFresh(time.Minute) {
		t.Fatal("disabled timing changed publication")
	}
}

func TestPartitionLearnerTimingBinding(t *testing.T) {
	timing := partitionSyncTiming{calls: 1, received: time.Now(), source: "gen1", slot: 42}
	if !timing.matches("gen1", 42) || timing.matches("gen2", 42) || timing.matches("gen1", 43) {
		t.Fatal("source and slot must both match")
	}
	for _, tc := range []partitionSyncTiming{
		{calls: 1, source: "gen1", slot: 42},
		{calls: 2, received: time.Now(), source: "gen1", slot: 42},
		{calls: 1, received: time.Now(), slot: 42},
		{calls: 1, received: time.Now(), source: "gen1"},
	} {
		if tc.matches(tc.source, tc.slot) {
			t.Fatal("ambiguous receive accepted")
		}
	}
}

func TestPartitionLearnerTimingOnlyAfterMatchedPublication(t *testing.T) {
	t.Setenv("GRANT_PARTITION_TIMING", "1")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	l, err := newPartitionLearner("docs", func(context.Context) (partition.Snapshot, error) {
		return localPermissionSnapshot(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	written := func() uint64 {
		t.Helper()
		if err := flushPartitionTiming(ctx); err != nil {
			t.Fatal(err)
		}
		return partitionTimings().written.Load()
	}
	before := written()
	timing, err := l.syncPartitionSnapshot(ctx, l.currentLearner())
	if err != nil || timing == nil {
		t.Fatalf("sync timing missing: %v", err)
	}
	if written() != before {
		t.Fatal("emitted before validation")
	}
	wrong := *timing
	wrong.source = "other-generation"
	if err := l.publishTimedPartitionView(ctx, &wrong); err != nil {
		t.Fatal(err)
	}
	if written() != before || !l.IsFresh(time.Minute) {
		t.Fatal("ambiguous timing emitted or affected publication")
	}
	if err := l.Rebaseline(ctx); err != nil {
		t.Fatal(err)
	}
	if written() != before+3 {
		t.Fatal("expected exactly three records for the cold snapshot")
	}
}
