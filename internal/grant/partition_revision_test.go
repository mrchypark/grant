package grant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
	"github.com/mrchypark/rhiza/pkg/partitionclient"
)

func TestPartitionRevisionAuthorization(t *testing.T) {
	ctx, s := serviceFixture(t)
	const provider = "revcheck"
	token := strings.Repeat("a", 32)
	exec := func(sql string) { t.Helper(); lifecycleExec(t, ctx, s, sql) }
	exec("INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('revcheck','Test',1,'now','now')")
	exec("INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES('reader','owner','reader','Reader','now','now')")
	exec("INSERT INTO actions(id,provider_id,code,name,risk_level,grantable_to_applications,created_at,updated_at) VALUES('revcheck.read','revcheck','read','Read','low',0,'now','now')")
	exec("INSERT INTO role_actions(role_id,action_id) VALUES('reader','revcheck.read')")
	exec(`INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at)
 VALUES('grant','user','owner','owner','revcheck','doc','a','reader','active','owner','now','now')`)
	refresh := func() {
		t.Helper()
		if _, err := s.store.RefreshProviderAuthzProjection(ctx, provider); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	reg, err := s.store.NewPartitionTokenRegistry(map[string]string{provider: token})
	if err != nil {
		t.Fatal(err)
	}
	h := reg.Handler()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); h.ServeHTTP(w, r) }))
	defer srv.Close()
	l, err := OpenPartitionLearner(PartitionLearnerConfig{Endpoint: srv.URL + "/partition", ProviderID: provider, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	req := ProjectionCheckRequest{OrganizationID: "owner", SubjectID: "owner", ActionID: "revcheck.read", ResourceType: "doc", ResourceID: "a"}
	check := func(want bool) {
		t.Helper()
		before := calls.Load()
		for _, consistency := range []string{"", "local"} {
			req.Consistency = consistency
			got, _, err := l.CheckProjectionPermission(ctx, req)
			if err != nil || got != want {
				t.Fatalf("allow=%t want=%t err=%v", got, want, err)
			}
		}
		if calls.Load() != before {
			t.Fatal("authorization contacted voter")
		}
	}
	if err := l.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	check(true)
	exec("UPDATE role_bindings SET state='revoked' WHERE id='grant'")
	refresh()
	check(true) // Before background installation only the old local view exists.
	if err := l.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	check(false)
	exec(`UPDATE provider_authz_projection SET payload_json='{"name":"legacy"}' WHERE partition_id='revcheck' AND entry_key='provider:revcheck'`)
	if err := l.Sync(ctx); err == nil || l.IsFresh(time.Minute) {
		t.Fatal("accepted unmarked view")
	}
	if got, _, err := l.CheckProjectionPermission(ctx, req); got || err == nil || ErrorStatus(err) != 503 {
		t.Fatalf("unvalidated view allow=%t err=%v", got, err)
	}
	exec("UPDATE role_bindings SET state='active' WHERE id='grant'")
	refresh()
	if err := l.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	if err := l.Sync(ctx); err == nil {
		t.Fatal("unexpected successful offline sync")
	}
	check(true)
}

type localPartitionService struct {
	calls, port int
	offline     bool
}

func (s *localPartitionService) Get(_ context.Context, _ string, out any) error {
	s.calls++
	if s.offline {
		return errors.New("offline")
	}
	return json.Unmarshal([]byte(fmt.Sprintf(`{"kind":"Service","apiVersion":"v1",
		"metadata":{"namespace":"test","name":"localhost","uid":"service","resourceVersion":"1"},
		"spec":{"type":"ClusterIP","ports":[{"port":%d,"protocol":"TCP"}],
		"selector":{"rhiza.mrchypark.dev/cluster-uid":"source","rhiza.mrchypark.dev/generation":"0"}}}`, s.port)), out)
}

func TestPartitionGuardedNoRequestSync(t *testing.T) {
	token := strings.Repeat("t", 32)
	var feeds atomic.Int32
	server := httptest.NewServer(partitionclient.SnapshotHandler(token, func(context.Context) (partitionclient.Snapshot, error) {
		feeds.Add(1)
		snap := localPermissionSnapshot()
		snap.SourceID = "guard-v1:source:0:" + strings.Repeat("1", 64)
		return partitionclient.Snapshot(snap), nil
	}))
	defer server.Close()
	svc := &localPartitionService{port: server.Listener.Addr().(*net.TCPAddr).Port}
	l, err := OpenGuardedPartitionLearner(GuardedPartitionLearnerConfig{
		Binding: partitionclient.Binding{Partition: "docs", Table: AuthzProjectionTable},
		Guard:   partitionclient.GuardConfig{Endpoint: fmt.Sprintf("http://localhost:%d/partition", svc.port), Token: token, Kubernetes: svc, Namespace: "test", ServiceUID: "service", SourceUID: "source", Durability: "BeforeAck"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got, _, err := l.CheckProjectionPermission(t.Context(), ProjectionCheckRequest{OrganizationID: "org", SubjectID: "u", ActionID: "read", ResourceType: "doc", ResourceID: "a"})
	if got || err == nil || ErrorStatus(err) != 503 || svc.calls != 0 {
		t.Fatalf("allow=%t err=%v service calls=%d", got, err, svc.calls)
	}
	if err := l.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if svc.calls != 2 || feeds.Load() != 1 {
		t.Fatal("explicit guarded Sync did not verify the Service")
	}
	svc.offline = true
	server.Close()
	got, slot, err := l.CheckProjectionPermission(t.Context(), ProjectionCheckRequest{OrganizationID: "org", SubjectID: "u", ActionID: "read", ResourceType: "doc", ResourceID: "a"})
	if !got || err != nil || slot != 42 || svc.calls != 2 || feeds.Load() != 1 {
		t.Fatalf("guarded local allow=%t slot=%d err=%v service calls=%d feeds=%d", got, slot, err, svc.calls, feeds.Load())
	}
}

func localPermissionSnapshot() partition.Snapshot {
	return partition.Snapshot{SourceID: "src", Partition: "docs", Table: AuthzProjectionTable, Slot: 42,
		Columns: strings.Fields("partition_id entry_key entry_kind organization_id subject_type subject_id application_id action_id resource_type resource_id allow valid_from valid_until payload_json"),
		Rows: [][]any{
			{"docs", "provider:docs", "provider_status", "", "normalized_v2", "", nil, nil, nil, nil, int64(1), nil, nil, `{"revision":"r1"}`},
			{"docs", "org", "org_status", "org", "", "", nil, nil, nil, nil, int64(1), nil, nil, nil},
			{"docs", "member", "org_membership", "org", "user", "u", nil, nil, nil, nil, int64(1), nil, nil, nil},
			{"docs", "edge", "role_action", "", "", "", "reader", "read", "", "", int64(1), nil, nil, nil},
			{"docs", "binding", "role_binding", "org", "user", "u", "reader", "", "doc", "a", int64(1), nil, nil, nil},
		}}
}

func TestPartitionLocalOnlyFreshness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		calls := 0
		l, err := newPartitionLearner("docs", func(context.Context) (partition.Snapshot, error) {
			calls++
			if calls > 1 {
				return partition.Snapshot{}, errors.New("offline")
			}
			return localPermissionSnapshot(), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		l.maxStaleness = 2 * time.Second
		if err := l.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		pdp := &PartitionPDP{learner: l, cfg: PartitionPDPConfig{MaxStaleness: time.Second}}
		req := ProjectionCheckRequest{OrganizationID: "org", SubjectID: "u", ActionID: "read", ResourceType: "doc", ResourceID: "a"}
		expect := func(err error, want int) {
			t.Helper()
			if err == nil || ErrorStatus(err) != want {
				t.Fatalf("expected %d got %v", want, err)
			}
		}
		assertRejected := func(consistency string, want int) {
			t.Helper()
			r := req
			r.Consistency = consistency
			_, err := l.Query(ctx, consistency, "SELECT 1 FROM provider_authz_projection")
			expect(err, want)
			_, _, err = l.CheckProjectionPermission(ctx, r)
			expect(err, want)
			_, _, err = pdp.CheckPermission(ctx, r)
			expect(err, want)
			_, _, err = l.GetActiveHTTPCapabilityCatalog(ctx, consistency)
			expect(err, want)
			_, _, err = l.GetActiveGRPCCapabilityCatalog(ctx, consistency)
			expect(err, want)
		}
		assertRejected("linearizable", 400)
		// Simulate scope entries left by an earlier revision or generation
		// at this same numeric slot. Neither is valid for the current view.
		pdp.scopeSlot = 42
		pdp.scopeCache = make(map[scopeCacheKey]*ScopeSnapshot)
		for _, key := range []scopeCacheKey{
			{source: "src", revision: "old", slot: 42, orgID: "org", userID: "u", actionID: "read", resourceType: "doc"},
			{source: "old", revision: "r1", slot: 42, orgID: "org", userID: "u", actionID: "read", resourceType: "doc"},
		} {
			pdp.scopeCache[key] = &ScopeSnapshot{slot: 42, containerAllowed: true}
		}
		scope, err := runWithSlotPin(ctx, l, pdp.cfg.MaxStaleness, func(pin *slotPin) (*ScopeSnapshot, error) {
			cap := HttpCapability{ActionID: &req.ActionID, Resource: &HttpCapabilityResource{ResourceType: "doc"}, RecordScope: &HttpRecordScopePolicy{MaxIDs: 10}}
			return pdp.resolveRecordScopePinned(ctx, "u", "org", cap, pin)
		})
		if err != nil || scope.ContainerAllowed() || !scope.Contains("a") || scope.Contains("other") {
			t.Fatalf("wrong cached scope: %v err=%v", scope, err)
		}
		if ok, _, err := pdp.CheckPermission(ctx, req); err != nil || !ok || calls != 1 {
			t.Fatalf("initial allow=%t err=%v calls=%d", ok, err, calls)
		}
		time.Sleep(1100 * time.Millisecond)
		if err := l.Sync(ctx); err == nil {
			t.Fatal("offline sync succeeded")
		}
		_, _, err = pdp.CheckPermission(ctx, req)
		expect(err, 503)
		if ok, _, err := l.CheckProjectionPermission(ctx, req); err != nil || !ok {
			t.Fatalf("fresh local allow=%t err=%v", ok, err)
		}
		pdp.cfg.MaxStaleness = time.Minute
		got, err := runWithSlotPin(ctx, l, pdp.cfg.MaxStaleness, func(*slotPin) (bool, error) { time.Sleep(time.Second); return true, nil })
		expect(err, 503)
		if got || l.IsFresh(time.Minute) {
			t.Fatal("expired view returned an allow")
		}
		assertRejected("local", 503)
		if m := l.PublicationMetrics(); m["age_expired"] == 0 || m["publication_wait"] != 0 {
			t.Fatalf("expired view diagnostics: %v", m)
		}
		_, _, err = l.GetPEPClient(ctx, "pep")
		expect(err, 503)
		_, err = l.BuildActiveHTTPCatalog(ctx, "pep")
		expect(err, 503)
		if calls != 2 {
			t.Fatalf("unexpected sync count: %d", calls)
		}
	})
}

func TestPartitionLocalPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		snap := localPermissionSnapshot()
		calls := 0
		release := make(chan struct{})
		l, err := newPartitionLearner("docs", func(context.Context) (partition.Snapshot, error) {
			calls++
			if calls == 2 {
				<-release
				return partition.Snapshot{}, errors.New("offline")
			}
			return snap, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if err := l.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		req := ProjectionCheckRequest{OrganizationID: "org", SubjectID: "u", ActionID: "read", ResourceType: "doc", ResourceID: "a"}
		go func() { _ = l.Sync(ctx) }()
		synctest.Wait()
		start := time.Now()
		allowed, _, err := l.CheckProjectionPermission(ctx, req)
		close(release)
		synctest.Wait()
		if !allowed || err != nil || time.Since(start) != 0 {
			t.Fatalf("blocked feed delayed local decision: allowed=%t err=%v elapsed=%s", allowed, err, time.Since(start))
		}
		// Split the SDK swap from validation so this gap is deterministic.
		begin := func(allow int64, marker string) *partitionPublication {
			pub := &partitionPublication{prior: l.installed.Load(), done: make(chan struct{})}
			l.publishing.Store(pub)
			snap = localPermissionSnapshot()
			snap.Slot = pub.prior.slot + 1
			snap.Rows[0][13] = marker
			snap.Rows[4][10] = allow
			if err := l.learner.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			return pub
		}
		finish := func(pub *partitionPublication) {
			_ = l.publishPartitionView(ctx)
			l.publishing.Store(nil)
			close(pub.done)
		}
		n := 0
		got, err := runWithSlotPin(ctx, l, 0, func(pin *slotPin) (bool, error) {
			n++
			if n == 1 {
				pub := begin(0, `{"revision":"r2"}`)
				go func() { time.Sleep(58 * time.Millisecond); finish(pub) }()
				return true, nil // Old result must be discarded.
			}
			return pin.revision != "r2", nil
		})
		if err != nil || got || n != 2 {
			t.Fatalf("retry got=%t err=%v attempts=%d", got, err, n)
		}
		pub := begin(1, `{"revision":"r3"}`)
		for _, d := range []time.Duration{time.Millisecond, 2 * partitionPublicationLimit} {
			call, cancel := context.WithTimeout(ctx, d)
			start := time.Now()
			ok, _, err := l.CheckProjectionPermission(call, req)
			cancel()
			if ok || ErrorStatus(err) != 503 || time.Since(start) != min(d, partitionPublicationLimit) {
				t.Fatalf("timeout: got=%t err=%v elapsed=%s", ok, err, time.Since(start))
			}
		}
		go func() { time.Sleep(124 * time.Millisecond); finish(pub) }()
		if ok, slot, err := l.CheckProjectionPermission(ctx, req); err != nil || !ok || slot != 44 {
			t.Fatalf("reallow got=%t slot=%d err=%v", ok, slot, err)
		}
		pub = begin(1, "{}")
		go func() { time.Sleep(time.Millisecond); finish(pub) }()
		if ok, _, err := l.CheckProjectionPermission(ctx, req); ok || ErrorStatus(err) != 503 || calls != 5 {
			t.Fatalf("invalid publication got=%t err=%v calls=%d", ok, err, calls)
		}
		m := l.PublicationMetrics()
		if m["publication_wait"] != 5 || m["publication_resumed"] != 2 || m["publication_timeout"] != 1 ||
			m["publication_canceled"] != 1 || m["validation_failed"] != 1 || m["not_ready"] != 1 ||
			m["age_expired"] != 0 || m["view_mismatch"] != 0 {
			t.Fatalf("publication diagnostics: %v", m)
		}
		m["publication_timeout"] = 0
		if l.PublicationMetrics()["publication_timeout"] != 1 {
			t.Fatal("metrics snapshot mutated learner counters")
		}
	})
}
