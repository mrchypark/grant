package grant

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
)

// Use a child to observe real timing output without redirecting shared stderr.
func TestDirectPartitionSnapshotTiming(t *testing.T) {
	const child = "GRANT_TEST_DIRECT_TIMING_CHILD"
	if os.Getenv(child) == "1" {
		st := directSnapshotFixture(t, 2)
		ctx, stopRequest := context.WithTimeout(t.Context(), time.Minute)
		defer stopRequest()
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
		expired, expire := context.WithDeadline(ctx, time.Unix(123, 0))
		defer expire()
		result := rhiza.QueryResponse{AppliedSlot: 154, Rows: [][]any{{"private-payload"}}}
		for _, c := range []context.Context{expired, cancelled} {
			if _, err := decodeDirectSnapshot(c, "private-source", "sample", result); err != c.Err() {
				t.Fatalf("decode context: %v", err)
			}
		}
		src := st.reusablePartitionSource("private-source", "sample")
		if _, err := src(cancelled); err != context.Canceled {
			t.Fatalf("gate: %v", err)
		}
		if _, err := st.Exec(ctx, "UPDATE provider_authz_projection SET allow=1"); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Exec(ctx, `INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,subject_type,allow,payload_json) VALUES('sample','provider:sample','provider_status','normalized_v2',1,'{"revision":"one"}')`); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			tr := StartAuthTrace(ctx, "")
			if _, err := src(tr); err != nil || AuthTraceStats(tr)["db_read"] != 1 {
				t.Fatalf("snapshot read: %v", err)
			}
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
	if strings.Contains(string(out), "private-") || strings.Contains(string(out), "binding:1") {
		t.Fatal("timing exposed private data")
	}
	var events []partitionTimingRecord
	for _, line := range strings.Split(string(out), "\n") {
		raw, ok := strings.CutPrefix(line, "grant_partition_timing ")
		if !ok {
			continue
		}
		var e partitionTimingRecord
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(e.Stage, "snapshot_") {
			events = append(events, e)
		}
	}
	want := []struct {
		stage  string
		rows   int
		reason string
	}{
		{"snapshot_sql", 2, ""},
		{"snapshot_decode", 2, ""},
		{"snapshot_sql", 2, ""},
		{"snapshot_decode_failed", 1, "projection_validation"},
		{"snapshot_sql_failed", 0, "canceled"},
		{"snapshot_decode_failed", 0, "deadline_exceeded"},
		{"snapshot_decode_failed", 0, "canceled"},
		{"snapshot_gate_failed", 0, "canceled"},
		{"snapshot_gate", 0, ""},
		{"snapshot_sql", 3, ""},
		{"snapshot_decode", 3, ""},
		{"snapshot_gate", 0, ""},
		{"snapshot_reuse", 3, ""},
	}
	if len(events) != len(want) {
		t.Fatalf("unexpected timing sequence: %+v", events)
	}
	for i, w := range want {
		e := events[i]
		if e.Stage != w.stage || e.Provider != "sample" || e.Rows != w.rows || e.Reason != w.reason {
			t.Fatalf("unexpected timing %d: %+v", i, e)
		}
		query := strings.HasPrefix(e.Stage, "snapshot_sql") || e.Stage == "snapshot_reuse"
		if e.DeadlineNS == 0 || e.ElapsedNS < 0 || e.StrongQueryNS > e.ElapsedNS || (e.StrongQueryNS > 0) != query {
			t.Fatalf("invalid interval: %+v", e)
		}
	}
	if events[5].DeadlineNS != time.Unix(123, 0).UnixNano() || events[5].Slot != 154 {
		t.Fatalf("invalid deadline diagnostic: %+v", events[5])
	}
	if events[0].Slot != events[1].Slot || events[2].Slot != events[3].Slot || events[2].Slot <= events[0].Slot {
		t.Fatalf("wrong timing slots: %+v", events)
	}
}
