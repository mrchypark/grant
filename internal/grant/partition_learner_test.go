package grant

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
	rhizanode "github.com/mrchypark/rhiza/pkg/node"
	"github.com/mrchypark/rhiza/pkg/partition"
)

func TestPartitionLearnerIsolationAndRefresh(t *testing.T) {
	const token = "partition-test-token-0123456789abcdef"
	var version atomic.Int64
	version.Store(1)

	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id", "allow"}
	providerASource := func(ctx context.Context) (partition.Snapshot, error) {
		v := version.Load()
		rows := [][]any{
			{"provider-a", "k1", "role_binding", "org-1", "user", "user-1", "r1", "", "doc", "d1", int64(1)},
			{"provider-a", "ra:1", "role_action", "", "", "", "r1", "doc.read", "", "", int64(1)},
			{"provider-a", "provider:a", "provider_status", "", "normalized_v2", "", nil, nil, nil, nil, int64(1)},
		}
		if v == 3 {
			rows[2][4] = ""
		} // old provider marker
		if v == 4 {
			rows[0][2] = "role_grant"
		} // mixed formats
		if v >= 2 {
			rows[0][10] = int64(0) // revoked on refresh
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

	srv := newPartitionTestServer(partition.SnapshotHandler(token, providerASource))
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
		"SELECT partition_id, allow FROM provider_authz_projection rb WHERE organization_id=? AND subject_id=? AND "+partitionRoleActionSQL,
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
	for _, v := range []int64{3, 4} {
		version.Store(v)
		if err := learner.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "/ops/partition/refresh") || learner.IsFresh(time.Minute) {
			t.Fatalf("legacy/mixed projection %d did not fail closed: %v", v, err)
		}
	}
	version.Store(5)
	if err := learner.Sync(context.Background()); err != nil || !learner.IsFresh(time.Minute) {
		t.Fatalf("resync after rebuild: %v", err)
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
	cols := []string{"partition_id", "entry_key", "entry_kind", "organization_id", "subject_type", "subject_id", "application_id", "action_id", "resource_type", "resource_id", "allow", "valid_until", "payload_json"}
	source := func(ctx context.Context) (partition.Snapshot, error) {
		return partition.Snapshot{
			SourceID:  "src-cat-1",
			Partition: "provider-a",
			Table:     AuthzProjectionTable,
			Slot:      10,
			Columns:   cols,
			Rows: [][]any{
				{"provider-a", "provider:provider-a", "provider_status", "", "normalized_v2", "", nil, "", "", "", int64(1), nil, `{"name":"Provider A"}`},
				{"provider-a", "http_cap_active:provider-a", "http_capability_active", "", "", "", nil, "", "", "", int64(1), nil, `{"generation":3,"catalogDigest":"sha256:abc","activatedAt":"2026-12-21T00:00:00Z","canonicalJson":"{\"capabilities\":[]}"}`},
				{"provider-a", "pep:pep-1", "pep_client", "", "service", "pep-1", nil, "", "", "", int64(1), nil, `{"pepClientId":"pep-1","authorizationMode":"user","lifecycle":"active","policyRevision":2}`},
			},
		}, nil
	}
	srv := newPartitionTestServer(partition.SnapshotHandler(token, source))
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

func TestPartitionFeedWatchTablesWakesFollowerVoter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	dirs := make([]string, 3)
	ids := make([]rhiza.NodeID, 3)
	for i := range dirs {
		dirs[i] = t.TempDir()
		id, err := rhizanode.PreparePersistentVoter(dirs[i])
		if err != nil {
			t.Fatalf("PreparePersistentVoter %d: %v", i, err)
		}
		ids[i] = id
	}
	cluster, err := rhizanode.PersistentClusterID(ids)
	if err != nil {
		t.Fatalf("PersistentClusterID: %v", err)
	}
	addrs := make([]string, 3)
	for i := range addrs {
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addrs[i] = udp.LocalAddr().String()
		_ = udp.Close()
	}
	tokens := []string{strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)}
	members := make([]rhiza.Member, 3)
	for i := range members {
		id := ids[i]
		members[i] = rhiza.Member{
			ID:          id,
			PeerURL:     "quic://" + addrs[i],
			PublicKey:   rhiza.PeerPublicKey(cluster, string(id), tokens[i]),
			WALIdentity: string(id),
		}
	}
	stores := make([]*Store, 3)
	openErrs := make([]error, 3)
	var wg sync.WaitGroup
	for i := range stores {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cfg := Config{
				Database: DatabaseConfig{
					DataDir:                dirs[i],
					NodeID:                 string(members[i].ID),
					ClusterID:              cluster,
					RuntimeMode:            "embedded",
					LocalNodeRole:          "voter",
					DefaultReadConsistency: ReadStrong,
					Rhiza: rhiza.Config{
						ClusterID:  cluster,
						NodeID:     string(members[i].ID),
						PeerAddr:   addrs[i],
						PeerToken:  tokens[i],
						AdminToken: strings.Repeat("z", 40),
						Members:    members,
					},
				},
			}
			stores[i], openErrs[i] = OpenStore(ctx, cfg)
		}(i)
	}
	wg.Wait()
	for i, err := range openErrs {
		if err != nil {
			t.Fatalf("open voter %d: %v", i, err)
		}
		st := stores[i]
		t.Cleanup(func() { _ = st.Close() })
	}
	if err := stores[0].EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}

	// Mount /partition on voter 1 (not voter 0) with a 10s long-poll wait.
	const feedToken = "watch-tables-follower-token-0123456789"
	handler, err := stores[1].MultiPartitionHandler(map[string]string{"compos": feedToken})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	learner, err := OpenPartitionLearner(PartitionLearnerConfig{
		Endpoint:     srv.URL + "/partition",
		Token:        feedToken,
		ProviderID:   "compos",
		LongPollWait: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = learner.Close() })
	if err := learner.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	runCtx, stopRun := context.WithCancel(ctx)
	t.Cleanup(stopRun)
	go func() { _ = learner.RunRefresh(runCtx, 2*time.Second) }()

	// Give the learner a brief moment to enter the 10s long-poll on voter 1.
	time.Sleep(150 * time.Millisecond)

	// Commit provider + role binding + projection refresh on voter 0 only.
	now := nowString()
	for _, sql := range []string{
		"INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('compos','Compos',1,'" + now + "','" + now + "')",
		"INSERT INTO actions(id,provider_id,code,name,risk_level,grantable_to_applications,created_at,updated_at) VALUES('compos.doc.read','compos','doc.read','Read','low',0,'" + now + "','" + now + "')",
		"INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES('r-compos','conalog-grant','r-compos','Compos Reader','" + now + "','" + now + "')",
		"INSERT INTO role_actions(role_id,action_id) VALUES('r-compos','compos.doc.read')",
		"INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES('b-compos','user','conalog-grant','conalog-grant','compos','doc','d1','r-compos','active','conalog-grant','" + now + "','" + now + "')",
	} {
		if _, err := stores[0].Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	grantStart := time.Now()
	if _, err := stores[0].RefreshProviderAuthzProjection(ctx, "compos"); err != nil {
		t.Fatal(err)
	}

	req := ProjectionCheckRequest{
		OrganizationID: "conalog-grant",
		SubjectType:    "user",
		SubjectID:      "conalog-grant",
		ActionID:       "compos.doc.read",
		ResourceType:   "doc",
		ResourceID:     "d1",
	}
	waitFor := func(want bool, label string) time.Duration {
		t.Helper()
		start := time.Now()
		deadline := start.Add(4 * time.Second) // strictly less than 10s LongPollWait
		for time.Now().Before(deadline) {
			allowed, _, err := learner.CheckProjectionPermission(ctx, req)
			if err == nil && allowed == want {
				return time.Since(start)
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("%s: learner attached to follower voter did not observe allowed=%v within 4s (WatchTables wakeup failed)", label, want)
		return 0
	}
	grantLatency := waitFor(true, "grant")
	t.Logf("cross-voter WatchTables grant wakeup latency: %s (total since refresh: %s)", grantLatency, time.Since(grantStart))

	// Revoke on voter 0 and verify follower voter 1 wakes learner immediately.
	if _, err := stores[0].Exec(ctx, "UPDATE role_bindings SET state='revoked' WHERE id='b-compos'"); err != nil {
		t.Fatal(err)
	}
	if _, err := stores[0].RefreshProviderAuthzProjection(ctx, "compos"); err != nil {
		t.Fatal(err)
	}
	revokeLatency := waitFor(false, "revoke")
	t.Logf("cross-voter WatchTables revoke wakeup latency: %s", revokeLatency)
}

func TestStorageStatusAndPartitionDiskCache(t *testing.T) {
	ctx := context.Background()
	st, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}

	status := st.StorageStatus()
	if !status.Ready || status.RuntimeMode != "embedded" || status.RetentionBarriers == nil {
		t.Fatalf("unexpected StorageStatus: %+v", status)
	}

	if err := st.ConfigurePartitionFeedCache(t.TempDir(), 16<<20); err != nil {
		t.Fatalf("ConfigurePartitionFeedCache: %v", err)
	}
	const token = "disk-cache-partition-token-0123456789"
	h, err := st.MultiPartitionHandler(map[string]string{"cached-provider": token})
	if err != nil {
		t.Fatalf("MultiPartitionHandler with DiskCache: %v", err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	learner, err := OpenPartitionLearner(PartitionLearnerConfig{
		Endpoint:   srv.URL + "/partition",
		Token:      token,
		ProviderID: "cached-provider",
	})
	if err != nil {
		t.Fatalf("OpenPartitionLearner: %v", err)
	}
	t.Cleanup(func() { _ = learner.Close() })
	if err := learner.Sync(ctx); err != nil {
		t.Fatalf("Sync through DiskCache: %v", err)
	}
	if !learner.Status().Ready {
		t.Fatalf("learner not ready after DiskCache sync: %+v", learner.Status())
	}
}
