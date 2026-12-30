package grant

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Use a child to observe real timing output without redirecting shared stderr.
func TestDirectPartitionSnapshotTiming(t *testing.T) {
	const child = "GRANT_TEST_DIRECT_TIMING_CHILD"
	if os.Getenv(child) == "1" {
		st := directSnapshotFixture(t, 2)
		ctx := t.Context()
		t.Setenv("GRANT_PARTITION_TIMING", "1")
		if _, err := st.directPartitionSnapshot(ctx, "source", "sample"); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Exec(ctx, "UPDATE provider_authz_projection SET allow=2 WHERE partition_id='sample' AND entry_key='binding:1'"); err != nil {
			t.Fatal(err)
		}
		if _, err := st.directPartitionSnapshot(ctx, "source", "sample"); err == nil || !strings.Contains(err.Error(), "invalid projection row") {
			t.Fatalf("expected decode rejection: %v", err)
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := st.directPartitionSnapshot(cancelled, "source", "sample"); err == nil {
			t.Fatal("cancelled query succeeded")
		}
		flushCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		if err := flushPartitionTiming(flushCtx); err != nil {
			t.Fatal(err)
		}
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDirectPartitionSnapshotTiming$")
	cmd.Env = append(os.Environ(), child+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("timing child: %v: %s", err, out)
	}
	type event struct {
		Stage, Provider string
		Slot            uint64
		Rows            int
	}
	var events []event
	for _, line := range strings.Split(string(out), "\n") {
		raw, ok := strings.CutPrefix(line, "grant_partition_timing ")
		if !ok {
			continue
		}
		var e event
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(e.Stage, "snapshot_") {
			events = append(events, e)
		}
	}
	want := []string{"snapshot_sql", "snapshot_decode", "snapshot_sql", "snapshot_decode_failed", "snapshot_sql_failed"}
	if len(events) != len(want) {
		t.Fatalf("unexpected timing sequence: %+v", events)
	}
	for i, stage := range want {
		if events[i].Stage != stage || events[i].Provider != "sample" || events[i].Rows != []int{2, 2, 2, 1, 0}[i] {
			t.Fatalf("unexpected timing %d: %+v", i, events)
		}
	}
	if events[0].Slot != events[1].Slot || events[2].Slot != events[3].Slot || events[2].Slot <= events[0].Slot {
		t.Fatalf("wrong timing slots: %+v", events)
	}
}
