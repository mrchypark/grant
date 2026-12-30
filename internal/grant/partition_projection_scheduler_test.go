package grant

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestProjectionSchedulerDeadlinesAndRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls []string
		tr := newPartitionTracker(func(ctx context.Context, k projectionKey) ([]string, error) {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) != 10*time.Second {
				t.Errorf("shared or missing deadline for %v", k)
			}
			calls = append(calls, k.provider)
			switch k.provider {
			case "":
				return []string{"slow", "healthy", "last"}, nil
			case "slow":
				if len(calls) == 2 {
					<-ctx.Done()
					return nil, ctx.Err()
				}
			case "healthy":
				time.Sleep(time.Second)
			}
			return nil, nil
		})
		defer tr.stop()
		tr.notify(t.Context(), projectionKey{org: "org"}, time.Second)
		time.Sleep(12 * time.Second)
		synctest.Wait()
		if !slices.Equal(calls, []string{"", "slow", "healthy", "last", "slow"}) {
			t.Fatalf("calls %v", calls)
		}
	})
}

func TestProjectionSchedulerFairCoalescing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls []string
		release := make(chan struct{})
		tr := newPartitionTracker(func(ctx context.Context, k projectionKey) ([]string, error) {
			calls = append(calls, k.provider)
			if len(calls) == 1 {
				select {
				case <-release:
				case <-ctx.Done():
				}
				return nil, errors.New("first attempt")
			}
			if k.provider == "" {
				return []string{"hot", "other"}, nil
			}
			return nil, nil
		})
		defer tr.stop()
		hot := projectionKey{provider: "hot"}
		first := tr.enqueue(hot, nil)
		synctest.Wait()
		tr.enqueue(projectionKey{provider: "inactive"}, nil)
		tr.enqueue(projectionKey{}, nil)
		next := tr.enqueue(hot, nil)
		for range 100 {
			if next == first || tr.enqueue(hot, nil) != next {
				t.Fatal("in-flight or duplicate job reused incorrectly")
			}
			tr.enqueue(projectionKey{}, nil)
		}
		synctest.Wait()
		if len(calls) != 1 {
			t.Fatal("overlapping worker")
		}
		close(release)
		time.Sleep(time.Second)
		synctest.Wait()
		if !slices.Equal(calls, []string{"hot", "inactive", "", "hot", "other"}) {
			t.Fatalf("calls %v", calls)
		}
	})
}

func TestProjectionSchedulerDiscoveryRetryAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls []string
		tr := newPartitionTracker(func(ctx context.Context, k projectionKey) ([]string, error) {
			calls = append(calls, k.provider)
			if len(calls) == 1 {
				return nil, errors.New("list failed")
			}
			if k.provider == "" {
				return []string{"blocked"}, nil
			}
			if k.provider == "blocked" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, nil
		})
		defer tr.stop()
		tr.notify(t.Context(), projectionKey{}, time.Second)
		synctest.Wait()
		before := time.Now()
		tr.notify(t.Context(), projectionKey{provider: "new"}, time.Second)
		if time.Since(before) != 0 {
			t.Fatal("retry blocked new work")
		}
		time.Sleep(250 * time.Millisecond)
		synctest.Wait()
		start := time.Now()
		tr.stop()
		if time.Since(start) != 0 || tr.enqueue(projectionKey{}, nil) != nil || !slices.Equal(calls, []string{"", "new", "", "blocked"}) {
			t.Fatalf("shutdown: %v", calls)
		}
	})
}

func TestProjectionSchedulerWriterExclusion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newPartitionTracker(nil)
		defer tr.stop()
		release, err := tr.lockWriter(t.Context(), "a")
		if err != nil {
			t.Fatal(err)
		}
		other, err := tr.lockWriter(t.Context(), "b")
		if err != nil {
			t.Fatal(err)
		}
		other()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := tr.lockWriter(ctx, "a"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("overlap: %v", err)
		}
		release()
		release, err = tr.lockWriter(t.Context(), "a")
		if err != nil {
			t.Fatal(err)
		}
		release()
	})
}

func TestProjectionSchedulerTraceDetachedFromCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		caller, cancel := context.WithCancel(StartAuthTrace(t.Context(), ""))
		cancel()
		attempts := 0
		tr := newPartitionTracker(func(ctx context.Context, key projectionKey) ([]string, error) {
			if err := ctx.Err(); err != nil {
				t.Errorf("worker inherited caller cancellation: %v", err)
			}
			if key.provider == "" {
				TracePhase(ctx, "db_read")()
				return []string{"a"}, nil
			}
			TracePhase(ctx, "db_write")()
			attempts++
			if attempts == 1 {
				return nil, errors.New("retry in background")
			}
			return nil, nil
		})
		defer tr.stop()
		tr.notify(caller, projectionKey{}, time.Second)
		time.Sleep(time.Second)
		synctest.Wait()
		stats := AuthTraceStats(caller)
		if attempts != 2 || stats["db_read"] != 1 || stats["db_write"] != 1 {
			t.Fatalf("attempts=%d traced reads=%d writes=%d", attempts, stats["db_read"], stats["db_write"])
		}
	})
}
