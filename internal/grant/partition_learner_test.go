package grant

import (
	"context"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	partition "github.com/mrchypark/rhiza/pkg/partitionclient"
)

func TestPartitionLearnerIsolationAndRefresh(t *testing.T) {
	const token = "partition-test-token-0123456789abcdef"
	var version atomic.Int64
	version.Store(1)

	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "action_id", "allow"}
	providerASource := func(ctx context.Context) (partition.Snapshot, error) {
		v := version.Load()
		rows := [][]any{
			{"provider-a", "k1", "role_grant", "org-1", "user", "user-1", "doc.read", int64(1)},
		}
		if v >= 2 {
			rows[0][7] = int64(0) // revoked on refresh
		}
		return partition.Snapshot{
			SourceID:  "src-test-a",
			Partition: "provider-a",
			Table:     AuthzProjectionTable,
			Slot:      uint64(v),
			Columns:   cols,
			Rows:      rows,
		}, nil
	}

	srv := httptest.NewServer(partition.SnapshotHandler(token, providerASource))
	defer srv.Close()

	learner, err := OpenPartitionLearner(PartitionLearnerConfig{
		Endpoint:   srv.URL + "/partition",
		Token:      token,
		ProviderID: "provider-a",
	})
	if err != nil {
		t.Fatalf("OpenPartitionLearner: %v", err)
	}
	defer learner.Close()

	if err := learner.Sync(context.Background()); err != nil {
		t.Fatalf("initial Sync: %v", err)
	}
	res, err := learner.Query(context.Background(), "local",
		"SELECT partition_id, allow FROM provider_authz_projection WHERE organization_id=? AND subject_id=? AND action_id=?",
		"org-1", "user-1", "doc.read")
	if err != nil {
		t.Fatalf("local Query: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0][0] != "provider-a" || res.Rows[0][1] != int64(1) {
		t.Fatalf("unexpected initial rows: %#v", res.Rows)
	}

	// Mutate source and verify local stays stale until linearizable read refreshes it.
	version.Store(2)
	localStale, err := learner.Query(context.Background(), "local", "SELECT allow FROM provider_authz_projection WHERE entry_key='k1'")
	if err != nil || len(localStale.Rows) != 1 || localStale.Rows[0][0] != int64(1) {
		t.Fatalf("expected stale local allow=1 before refresh, got %#v (err=%v)", localStale.Rows, err)
	}
	fresh, err := learner.Query(context.Background(), "linearizable", "SELECT allow FROM provider_authz_projection WHERE entry_key='k1'")
	if err != nil || len(fresh.Rows) != 1 || fresh.Rows[0][0] != int64(0) {
		t.Fatalf("expected linearizable allow=0 after update, got %#v (err=%v)", fresh.Rows, err)
	}
	// After linearizable refresh, local read also sees the updated state.
	localAfter, err := learner.Query(context.Background(), "local", "SELECT allow FROM provider_authz_projection WHERE entry_key='k1'")
	if err != nil || len(localAfter.Rows) != 1 || localAfter.Rows[0][0] != int64(0) {
		t.Fatalf("expected local allow=0 after refresh, got %#v (err=%v)", localAfter.Rows, err)
	}
}

func TestPartitionLearnerRejectsEmptyProviderAndUnmanagedVoter(t *testing.T) {
	if _, err := OpenPartitionLearner(PartitionLearnerConfig{Endpoint: "http://127.0.0.1:8080/partition", Token: "tok"}); err == nil {
		t.Fatal("expected error for empty provider ID")
	}
	if _, err := (&Store{}).PartitionHandler("provider-a", "tok"); err == nil {
		t.Fatal("expected error when Store is not managed")
	}
}

func TestPartitionLearnerCatalogAndPEPClient(t *testing.T) {
	const token = "partition-test-token-0123456789abcdef"
	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "action_id", "allow", "valid_until", "payload_json"}
	source := func(ctx context.Context) (partition.Snapshot, error) {
		return partition.Snapshot{
			SourceID:  "src-cat-1",
			Partition: "provider-a",
			Table:     AuthzProjectionTable,
			Slot:      10,
			Columns:   cols,
			Rows: [][]any{
				{"provider-a", "provider:provider-a", "provider_status", "", "", "", "", int64(1), nil, `{"name":"Provider A"}`},
				{"provider-a", "http_cap_active:provider-a", "http_capability_active", "", "", "", "", int64(1), nil, `{"generation":3,"catalogDigest":"sha256:abc","activatedAt":"2026-12-21T00:00:00Z","canonicalJson":"{\"capabilities\":[]}"}`},
				{"provider-a", "pep:pep-1", "pep_client", "", "service", "pep-1", "", int64(1), nil, `{"pepClientId":"pep-1","authorizationMode":"user","lifecycle":"active","policyRevision":2}`},
			},
		}, nil
	}
	srv := httptest.NewServer(partition.SnapshotHandler(token, source))
	defer srv.Close()

	learner, err := OpenPartitionLearner(PartitionLearnerConfig{
		Endpoint:   srv.URL + "/partition",
		Token:      token,
		ProviderID: "provider-a",
	})
	if err != nil {
		t.Fatalf("OpenPartitionLearner: %v", err)
	}
	defer learner.Close()

	if err := learner.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	cat, slot, err := learner.GetActiveHTTPCapabilityCatalog(context.Background(), "local")
	if err != nil || cat == nil || slot != 10 || cat.Generation != 3 || cat.CatalogDigest != "sha256:abc" {
		t.Fatalf("unexpected catalog: cat=%#v slot=%d err=%v", cat, slot, err)
	}
	pep, _, err := learner.GetPEPClient(context.Background(), "pep-1")
	if err != nil || pep == nil || !pep.Active || pep.AuthorizationMode != "user" || pep.PolicyRevision != 2 {
		t.Fatalf("unexpected pep client: pep=%#v err=%v", pep, err)
	}
}
