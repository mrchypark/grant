package grant

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

func TestPartitionLearnerRefreshTransientRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls atomic.Int64
		l, err := newPartitionLearner("docs", func(context.Context) (partition.Snapshot, error) {
			attempt := calls.Add(1)
			if attempt%2 != 0 {
				return partition.Snapshot{}, errors.New("temporary outage")
			}
			s := localPermissionSnapshot()
			if attempt == 4 {
				s.Slot++
				s.Rows[0][13] = `{"revision":"r2"}`
				s.Rows = s.Rows[:len(s.Rows)-1] // revoke the binding
			}
			return s, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		done := make(chan error, 1)
		go func() { done <- l.RunRefresh(ctx, 2*time.Second) }()
		defer func() {
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("refresh: %v", err)
			}
		}()
		req := ProjectionCheckRequest{OrganizationID: "org", SubjectID: "u", ActionID: "read", ResourceType: "doc", ResourceID: "a"}
		for i := range 2 {
			synctest.Wait()
			if got := calls.Load(); got != 2*int64(i)+1 {
				t.Fatalf("expected one failed attempt in streak %d, total calls=%d", i, got)
			}
			time.Sleep(125 * time.Millisecond)
			synctest.Wait()
			allowed, slot, err := l.CheckProjectionPermission(ctx, req)
			if got := calls.Load(); got != 2*int64(i)+2 || err != nil || allowed != (i == 0) || slot != uint64(42+i) {
				t.Fatalf("streak %d: calls=%d allowed=%t slot=%d err=%v", i, got, allowed, slot, err)
			}
			if i == 0 {
				time.Sleep(2 * time.Second)
			}
		}
	})
}

func TestPartitionLearnerRefreshSustainedFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var attempts []time.Time
		l, err := newPartitionLearner("docs", func(context.Context) (partition.Snapshot, error) {
			attempts = append(attempts, time.Now())
			if len(attempts) == 8 {
				cancel()
			}
			return partition.Snapshot{}, errors.New("offline")
		})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if err := l.RunRefresh(ctx, 2*time.Second); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		for i, base := range []time.Duration{100 * time.Millisecond, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second} {
			if gap := attempts[i+1].Sub(attempts[i]); gap < base*3/4 || gap > base*5/4 {
				t.Fatalf("retry %d: gap %v outside jitter range for %v", i+1, gap, base)
			}
		}
	})
}
