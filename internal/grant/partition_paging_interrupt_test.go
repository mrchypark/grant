package grant

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

func TestPartitionInterruptedPagedSync(t *testing.T) {
	const token = "paging-test-token-0123456789abcdef"
	ctx := t.Context()
	scope := partition.Scope{SourceID: "test-source", Partition: "docs", Table: AuthzProjectionTable}
	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id", "allow", "valid_from", "valid_until", "payload_json"}
	rows := [][]any{
		{"docs", "provider:docs", "provider_status", "", "normalized_v2", "", nil, nil, nil, nil, int64(1), nil, nil, `{"revision":"fixture"}`},
		{"docs", "b", "org_status", "org", "", "", nil, nil, nil, nil, int64(1), nil, nil, nil},
		{"docs", "c", "org_membership", "org", "user", "reader", nil, nil, nil, nil, int64(1), nil, nil, nil},
		{"docs", "d", "role_action", "", "", "", "role", "docs.read", "", "", int64(1), nil, nil, nil},
	}
	for i := range 12000 {
		id := fmt.Sprintf("doc%05d", i)
		rows = append(rows, []any{"docs", id, "role_binding", "org", "user", "reader", "role", "", "doc", id, int64(1), nil, nil, nil})
	}
	source := func(context.Context) (partition.Snapshot, error) {
		return partition.Snapshot{SourceID: scope.SourceID, Partition: scope.Partition, Table: scope.Table, Slot: 42, Columns: cols, Rows: rows}, nil
	}
	feed := partition.FeedHandler(func(*http.Request) (partition.ResolvedSource, error) {
		return partition.ResolvedSource{Scope: scope, Source: source, Key: token}, nil
	}, partition.NewFeedStore(partition.FeedConfig{PKCols: []int{0, 1}}))
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The SDK streams pages in one HTTP response. Cut the real wire body
		// midway through a three-page snapshot, without decoding its format.
		r = r.WithContext(partitionContext(r.Context()))
		if requests.Add(1) != 1 {
			feed.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		feed.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK || rec.Body.Len() < 2 {
			t.Errorf("unexpected snapshot response: status=%d bytes=%d", rec.Code, rec.Body.Len())
			return
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		if _, err := w.Write(rec.Body.Bytes()[:rec.Body.Len()/2]); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	l, err := OpenPartitionLearner(PartitionLearnerConfig{ProviderID: "docs", Token: token, Endpoint: srv.URL + "/partition", LongPollWait: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Sync(ctx); err == nil || requests.Load() != 1 {
		t.Fatalf("requests=%d err=%v", requests.Load(), err)
	}
	if _, ok := l.LastSyncAge(); ok || l.Status().AppliedSlot != 0 {
		t.Fatal("incomplete sync marked successful")
	}
	check := func(id string, want bool) {
		t.Helper()
		got, slot, err := l.CheckProjectionPermission(ctx, ProjectionCheckRequest{OrganizationID: "org", SubjectID: "reader", ResourceType: "doc", ResourceID: id, ActionID: "docs.read"})
		if got != want || want && (err != nil || slot != 42) {
			t.Fatalf("%s allow=%t slot=%d err=%v", id, got, slot, err)
		}
	}
	check("doc00000", false)
	check("doc11999", false)
	if err := l.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	check("doc00000", true)
	check("doc11999", true)
}
