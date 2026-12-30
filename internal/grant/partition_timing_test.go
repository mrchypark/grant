package grant

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

// Capture real stderr in a child so other tests never see a substituted fd.
func TestPartitionTiming(t *testing.T) {
	const workers = 32
	const provider = "test\nprovider"
	if os.Getenv("GRANT_TEST_TIMING_CHILD") == "1" {
		t.Setenv("GRANT_PARTITION_TIMING", "true")
		partitionTiming("disabled", "test", 1, time.Now(), 1)
		t.Setenv("GRANT_PARTITION_TIMING", "1")
		var wg sync.WaitGroup
		for i := range workers {
			wg.Go(func() {
				partitionTiming("sample", provider, ^uint64(0), time.Now().Add(-time.Millisecond), i)
			})
		}
		wg.Wait()

		last := feedRevisionTracker{slot: 1, revisions: map[string]string{"a": "old", "b": "same"}}
		scopes := func() []partition.Scope { return []partition.Scope{{Partition: "a"}, {Partition: "b"}} }
		wake := func(event uint64, view feedRevisionTracker, wantHint uint64) {
			last.wake(t.Context(), event, func(context.Context) feedRevisionTracker { return view }, scopes, func(_ partition.Scope, slot uint64) {
				if slot != wantHint {
					t.Fatalf("hint %d, want %d", slot, wantHint)
				}
			})
		}
		next := feedRevisionTracker{slot: 4, revisions: map[string]string{"a": "new", "b": "same"}}
		wake(2, next, 4)                  // Only a changed. Measure event 2, still notify at 4.
		wake(4, next, 0)                  // Already covered; no log.
		wake(5, feedRevisionTracker{}, 5) // Failed read broadcasts to both.
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := flushPartitionTiming(ctx); err != nil {
			t.Fatal(err)
		}
		return
	}

	var stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPartitionTiming$")
	cmd.Env = append(os.Environ(), "GRANT_TEST_TIMING_CHILD=1")
	cmd.Stderr = &stderr
	start := time.Now().UnixNano()
	if out, err := cmd.Output(); err != nil {
		t.Fatalf("child: %v: %s", err, out)
	}
	end := time.Now().UnixNano()
	lines := strings.Split(strings.TrimSuffix(stderr.String(), "\n"), "\n")
	if len(lines) != workers+4 || !strings.HasSuffix(stderr.String(), "\n") {
		t.Fatalf("unexpected stderr lines: %d", len(lines))
	}
	seen := make(map[int]bool)
	for i, line := range lines {
		raw, ok := strings.CutPrefix(line, "grant_partition_timing ")
		var fields map[string]json.RawMessage
		if !ok || json.Unmarshal([]byte(raw), &fields) != nil || len(fields) != 6 {
			t.Fatalf("invalid record %d", i)
		}
		var stage, id string
		var slot uint64
		var at, elapsed int64
		var rows int
		for name, dst := range map[string]any{"stage": &stage, "provider": &id, "slot": &slot, "at_ns": &at, "elapsed_ns": &elapsed, "rows": &rows} {
			if err := json.Unmarshal(fields[name], dst); err != nil {
				t.Fatalf("record %d %s: %v", i, name, err)
			}
		}
		if at < start || at > end || elapsed < 0 {
			t.Fatalf("bad timestamps for record %d", i)
		}
		if i < workers {
			if stage != "sample" || id != provider || slot != ^uint64(0) || elapsed < time.Millisecond.Nanoseconds() || rows < 0 || rows >= workers || seen[rows] {
				t.Fatalf("invalid sample %d", i)
			}
			seen[rows] = true
			continue
		}
		j := i - workers
		if stage != []string{"watch", "watch_hint", "watch", "watch"}[j] || rows != 0 || slot != []uint64{2, 4, 5, 5}[j] || id != []string{"a", "a", "a", "b"}[j] {
			t.Fatalf("invalid watch record %d", j)
		}
	}
}

type stalledTimingWriter struct {
	release chan struct{}
	lines   bytes.Buffer
}

func (w *stalledTimingWriter) Write(p []byte) (int, error) {
	<-w.release
	return w.lines.Write(p)
}

func TestPartitionTimingBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &stalledTimingWriter{release: make(chan struct{})}
		s := &partitionTimingSink{queue: make(chan timingItem, 2), out: w}
		s.offer(partitionTimingRecord{Slot: 1})
		synctest.Wait() // The only worker is stuck writing the first line.
		for i := range 100 {
			s.offer(partitionTimingRecord{Slot: uint64(i + 2)})
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := s.flush(ctx); err != context.DeadlineExceeded {
			t.Fatalf("blocked flush: %v", err)
		}
		if got := s.dropped.Load(); got != 98 {
			t.Fatalf("drops=%d, want 98", got)
		}
		close(w.release)
		synctest.Wait()
		if s.running.Load() || s.written.Load() != 3 {
			t.Fatal("worker did not drain and exit")
		}
		s.offer(partitionTimingRecord{Slot: 102})
		if err := s.flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if s.running.Load() || s.written.Load() != 4 || bytes.Count(w.lines.Bytes(), []byte("\n")) != 4 {
			t.Fatal("idle restart lost a record")
		}
	})
}

type failedTimingWriter struct{}

func (failedTimingWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestPartitionTimingWriteError(t *testing.T) {
	s := &partitionTimingSink{queue: make(chan timingItem, 1), out: failedTimingWriter{}}
	s.offer(partitionTimingRecord{})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := s.flush(ctx); err != nil {
		t.Fatal(err)
	}
	if s.writeErrors.Load() != 1 || s.written.Load() != 0 || s.dropped.Load() != 0 {
		t.Fatal("incorrect failed-write accounting")
	}
}
