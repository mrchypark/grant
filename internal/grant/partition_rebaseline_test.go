package grant

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func seedLineageVoter(t *testing.T, clusterID, docID string) (*Store, http.Handler) {
	t.Helper()
	ctx := context.Background()
	store, err := OpenStore(ctx, Config{
		Database: DatabaseConfig{
			DataDir:                t.TempDir(),
			ClusterID:              clusterID,
			NodeID:                 clusterID + "-1",
			DefaultReadConsistency: ReadStrong,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := nowString()
	for _, q := range []string{
		"INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('compos','Compos',1,'" + now + "','" + now + "')",
		"INSERT INTO users(id,display_name,active,created_at) VALUES('alice','Alice',1,'" + now + "')",
		"INSERT INTO organizations(id,name,created_at,updated_at) VALUES('org-1','Org 1','" + now + "','" + now + "')",
		"INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('mem-1','org-1','alice','member','active','" + now + "','" + now + "')",
		"INSERT INTO actions(id,provider_id,code,name,risk_level,grantable_to_applications,created_at,updated_at) VALUES('compos.doc.read','compos','doc.read','Read','low',0,'" + now + "','" + now + "')",
		"INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES('role-1','org-1','reader','Reader','" + now + "','" + now + "')",
		"INSERT INTO role_actions(role_id,action_id) VALUES('role-1','compos.doc.read')",
		"INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES('rb-1','user','alice','org-1','compos','doc','" + docID + "','role-1','active','alice','" + now + "','" + now + "')",
	} {
		if _, err := store.Exec(ctx, q); err != nil {
			t.Fatalf("seed %s: %v", q, err)
		}
	}
	if _, err := store.RefreshProviderAuthzProjection(ctx, "compos"); err != nil {
		t.Fatal(err)
	}
	reg, err := store.NewPartitionTokenRegistry(map[string]string{
		"compos": strings.Repeat("k", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	return store, reg.Handler()
}

func TestPartitionLearnerAutoRebaselineOnLineageSwitch(t *testing.T) {
	ctx := context.Background()
	_, handlerGen1 := seedLineageVoter(t, "rhiza-gen1", "doc-1")
	_, handlerGen2 := seedLineageVoter(t, "rhiza-gen2", "doc-2")

	var active atomic.Pointer[http.Handler]
	active.Store(&handlerGen1)
	var return503 atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if return503.Load() {
			http.Error(w, "switching", http.StatusServiceUnavailable)
			return
		}
		(*active.Load()).ServeHTTP(w, r)
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	learner, err := OpenPartitionLearner(PartitionLearnerConfig{
		Endpoint:        srv.URL + "/partition",
		Token:           strings.Repeat("k", 32),
		ProviderID:      "compos",
		DataDir:         dataDir,
		MaxStaleness:    30 * time.Second,
		LongPollWait:    200 * time.Millisecond,
		RefreshInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = learner.Close() }()

	// 1. Initial sync against generation 1.
	if err := learner.Sync(ctx); err != nil {
		t.Fatalf("initial sync gen1: %v", err)
	}
	gen1Source := learner.Status().SourceID
	if gen1Source == "" {
		t.Fatal("expected non-empty gen1 SourceID")
	}
	allowed, _, err := learner.CheckProjectionPermission(ctx, ProjectionCheckRequest{
		OrganizationID: "org-1", SubjectID: "alice", ActionID: "compos.doc.read", ResourceType: "doc", ResourceID: "doc-1",
	})
	if err != nil || !allowed {
		t.Fatalf("expected doc-1 allowed on gen1, got allowed=%v err=%v", allowed, err)
	}

	// 2. Switch upstream voter to generation 2 (new Rhiza lineage!).
	active.Store(&handlerGen2)
	if err := learner.Sync(ctx); err != nil {
		t.Fatalf("sync after lineage switch must auto-rebaseline, got: %v", err)
	}
	gen2Source := learner.Status().SourceID
	if gen2Source == "" || gen2Source == gen1Source {
		t.Fatalf("expected new SourceID after lineage switch, gen1=%q gen2=%q", gen1Source, gen2Source)
	}
	if got := learner.PublicationMetrics()["rebaselines"]; got != 1 {
		t.Fatalf("expected rebaselines=1, got %d", got)
	}
	if !learner.IsFresh(30 * time.Second) {
		t.Fatal("expected learner to be fresh after auto-rebaseline")
	}

	// Verify projection reflects gen2 (doc-1 revoked, doc-2 allowed).
	allowed1, _, err := learner.CheckProjectionPermission(ctx, ProjectionCheckRequest{
		OrganizationID: "org-1", SubjectID: "alice", ActionID: "compos.doc.read", ResourceType: "doc", ResourceID: "doc-1",
	})
	if err != nil || allowed1 {
		t.Fatalf("expected doc-1 denied on gen2, got allowed=%v err=%v", allowed1, err)
	}
	allowed2, _, err := learner.CheckProjectionPermission(ctx, ProjectionCheckRequest{
		OrganizationID: "org-1", SubjectID: "alice", ActionID: "compos.doc.read", ResourceType: "doc", ResourceID: "doc-2",
	})
	if err != nil || !allowed2 {
		t.Fatalf("expected doc-2 allowed on gen2, got allowed=%v err=%v", allowed2, err)
	}

	// Verify stale partition-view DB file from gen1 was removed.
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	dbFiles := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "partition-view-") && filepath.Ext(e.Name()) == ".db" {
			dbFiles++
		}
	}
	if dbFiles != 1 {
		t.Fatalf("expected 1 active partition-view DB file after rebaseline, got %d (%v)", dbFiles, entries)
	}

	// 3. When DisableAutoRebaseline=true, lineage switch fails closed until explicit Rebaseline().
	manualLearner, err := OpenPartitionLearner(PartitionLearnerConfig{
		Endpoint:              srv.URL + "/partition",
		Token:                 strings.Repeat("k", 32),
		ProviderID:            "compos",
		DataDir:               t.TempDir(),
		MaxStaleness:          30 * time.Second,
		DisableAutoRebaseline: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = manualLearner.Close() }()
	active.Store(&handlerGen1)
	if err := manualLearner.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	active.Store(&handlerGen2)
	if err := manualLearner.Sync(ctx); err == nil || !strings.Contains(err.Error(), "partition lineage mismatch") {
		t.Fatalf("expected partition lineage mismatch with DisableAutoRebaseline, got %v", err)
	}
	// Confirmed lineage mismatch must immediately fail closed even when auto-rebaseline is disabled.
	if manualLearner.IsFresh(30 * time.Second) {
		t.Fatal("manual learner must immediately fail closed after confirmed partition lineage mismatch")
	}

	// If cold resync fails (upstream 503), learner remains failed closed (IsFresh == false).
	return503.Store(true)
	if err := manualLearner.Rebaseline(ctx); err == nil {
		t.Fatal("expected Rebaseline error while upstream returns 503")
	}
	if manualLearner.IsFresh(30 * time.Second) {
		t.Fatal("learner must remain fail closed after failed Rebaseline")
	}

	// Once upstream recovers, Rebaseline succeeds and restores freshness.
	return503.Store(false)
	if err := manualLearner.Rebaseline(ctx); err != nil {
		t.Fatalf("manual Rebaseline failed after upstream recovery: %v", err)
	}
	if !manualLearner.IsFresh(30 * time.Second) || manualLearner.Status().SourceID != gen2Source {
		t.Fatalf("expected fresh gen2 after manual Rebaseline, status=%+v", manualLearner.Status())
	}

	// If a manual Rebaseline fails on a HEALTHY learner (e.g. client cancel/upstream 503),
	// the healthy learner must NOT be knocked offline.
	return503.Store(true)
	if err := manualLearner.Rebaseline(ctx); err == nil {
		t.Fatal("expected manual Rebaseline to fail while upstream is 503")
	}
	if !manualLearner.IsFresh(30 * time.Second) {
		t.Fatal("failed manual Rebaseline on a healthy learner must keep current view intact")
	}
	return503.Store(false)
}
