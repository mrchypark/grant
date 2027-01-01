package grant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

func TestPartitionLearnerRefreshTiming(t *testing.T) {
	const interval = 20 * time.Millisecond
	// Capture the real sink without changing stderr or the logger of other tests.
	if os.Getenv("GRANT_TEST_REFRESH_CHILD") == "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var attempts int
		l, err := newPartitionLearner("docs", func(call context.Context) (partition.Snapshot, error) {
			attempts++
			if attempts == 1 {
				return partition.Snapshot{}, errors.New("503 private-fixture-detail")
			}
			cancel()
			return partition.Snapshot{}, call.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if err := l.RunRefresh(ctx, interval); !errors.Is(err, context.Canceled) || attempts != 2 {
			t.Fatal("unexpected refresh or cancellation behavior")
		}
		if err := flushPartitionTiming(t.Context()); err != nil {
			t.Fatal(err)
		}
		return
	}

	for _, enabled := range []string{"true", "1"} {
		var stderr bytes.Buffer
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPartitionLearnerRefreshTiming$")
		cmd.Env = append(os.Environ(), "GRANT_TEST_REFRESH_CHILD=1", "GRANT_PARTITION_TIMING="+enabled)
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		var got []partitionTimingRecord
		for line := range strings.SplitSeq(stderr.String(), "\n") {
			raw, ok := strings.CutPrefix(line, "grant_partition_timing ")
			if !ok {
				continue // Existing slog warning is separate from timing.
			}
			var r partitionTimingRecord
			if strings.Contains(raw, "private-fixture-detail") || json.Unmarshal([]byte(raw), &r) != nil ||
				r.Provider != "docs" || r.Slot != 0 || r.Rows != 0 {
				t.Fatal("invalid or unsafe refresh timing")
			}
			got = append(got, r)
		}
		if enabled != "1" {
			if len(got) != 0 {
				t.Fatal("timing must require exact opt-in")
			}
			continue
		}
		want := []string{"learner_sync_start", "learner_sync_failed", "learner_retry", "learner_sync_start", "learner_sync_failed"}
		if len(got) != len(want) {
			t.Fatalf("got %d timing records", len(got))
		}
		for i, stage := range want {
			if got[i].Stage != stage {
				t.Fatalf("unexpected stage at %d", i)
			}
		}
		start, fail, retry, next, stop := got[0], got[1], got[2], got[3], got[4]
		if start.DeadlineNS <= start.AtNS || start.DeadlineNS-start.AtNS > int64(5*time.Second) ||
			fail.DeadlineNS != start.DeadlineNS || next.DeadlineNS != start.DeadlineNS || stop.DeadlineNS != next.DeadlineNS {
			t.Fatal("effective parent deadline not preserved")
		}
		if fail.ElapsedNS <= 0 || fail.Reason != "sync_failed" || fail.RetryDelayNS < int64(interval*3/4) ||
			fail.RetryDelayNS > int64(interval*5/4) || retry.ElapsedNS < fail.RetryDelayNS || retry.AtNS != next.AtNS {
			t.Fatal("failure, planned backoff or observed retry gap incorrect")
		}
		if stop.Reason != "canceled" || stop.RetryDelayNS != 0 {
			t.Fatal("shutdown reported as a scheduled retry")
		}
	}
}

func TestLearnerSyncFailureReason(t *testing.T) {
	if learnerSyncFailureReason(context.DeadlineExceeded, errors.New("transport stopped")) != "deadline_exceeded" ||
		learnerSyncFailureReason(nil, fmt.Errorf("wrapped: %w", context.DeadlineExceeded)) != "deadline_exceeded" ||
		learnerSyncFailureReason(nil, errors.New("context canceled")) != "sync_failed" {
		t.Fatal("context failure must use typed errors, not text")
	}
}
