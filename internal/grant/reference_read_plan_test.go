package grant

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
)

// Test-only coherent backend: every fixture write uses mu, held across the
// complete batch. SQL runs on a real native Local store. This is NOT an
// implementation/qualification of the official Rhiza snapshot or wire API.
type referenceBatchFixture struct {
	mu    sync.RWMutex
	store *Store
	hints referencePrincipalHint
	calls atomic.Int32
}

func newReferenceBatchFixture(t *testing.T, kind string) *referenceBatchFixture {
	t.Helper()
	ctx := context.Background()
	s, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error("fixture close failed")
		}
	})
	return prepareReferenceBatchFixture(t, s, kind)
}
func prepareReferenceBatchFixture(t *testing.T, s *Store, kind string) *referenceBatchFixture {
	t.Helper()
	ctx := context.Background()
	if err := s.EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}
	identity := ExternalIdentityMaterialization{Provider: "batch-fixture", ExternalUserID: "synthetic-reader"}
	u, err := s.EnsureExternalIdentity(ctx, identity)
	if err != nil {
		t.Fatal(err)
	}
	f := &referenceBatchFixture{store: s, hints: referencePrincipalHint{Identity: identity, UserID: u.ID, OrganizationID: "conalog-grant"}}
	f.write(t,
		Statement{SQL: "INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('batch-member','conalog-grant',?,'member','active','now','now')", Args: []any{u.ID}},
		Statement{SQL: "INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('batch-provider','Batch',1,'now','now')"},
		Statement{SQL: "INSERT INTO actions(id,provider_id,code,name,risk_level,visibility_granting,grantable_to_applications,created_at,updated_at) VALUES('batch-provider.read','batch-provider','read','Read','low',0,1,'now','now')"},
		Statement{SQL: "INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES('batch-role','conalog-grant','batch','Batch','now','now')"},
		Statement{SQL: "INSERT INTO role_actions(role_id,action_id) VALUES('batch-role','batch-provider.read')"},
	)
	for _, id := range []string{"a", "b"} {
		state := "active"
		if id == "b" {
			state = "disabled"
		}
		f.write(t, Statement{SQL: "INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES(?,'user',?,'conalog-grant','batch-provider','item',?,'batch-role',?,'conalog-grant','now','now')", Args: []any{"binding-" + id, u.ID, id, state}})
	}
	mode := "user"
	pep, err := s.UpsertProviderPepClient(ctx, "batch-provider", "batch-pep", "conalog-grant", UpsertProviderPepClient{Lifecycle: "active", AuthorizationMode: &mode})
	if err != nil {
		t.Fatal(err)
	}
	f.hints.PEP = pep
	if kind != "" {
		contract := digestBytes([]byte("batch-capability"))
		digest := digestBytes([]byte("batch-catalog"))
		payload := fmt.Sprintf(`{"capabilities":[{"capabilityId":"batch-read","version":1,"enabled":true,"contractDigest":%q,"actionId":"batch-provider.read"}]}`, contract)
		prefix := "provider_" + kind + "_capability_"
		f.write(t, Statement{SQL: "INSERT INTO " + prefix + "sets(provider_id,generation,catalog_digest,canonical_json,created_at) VALUES('batch-provider',1,?,?,'now')", Args: []any{digest, payload}})
		if kind == "http" {
			f.write(t, Statement{SQL: "INSERT INTO " + prefix + "active(provider_id,generation,catalog_digest,activated_at,activated_by) VALUES('batch-provider',1,?,'now','conalog-grant')", Args: []any{digest}})
		} else {
			f.write(t, Statement{SQL: "INSERT INTO " + prefix + "active(provider_id,generation,catalog_digest,activated_at) VALUES('batch-provider',1,?,'now')", Args: []any{digest}})
		}
		f.hints.Catalog = &referenceCatalogHint{Kind: kind, ProviderID: "batch-provider", Generation: 1, Digest: digest, CanonicalDigest: digestBytes([]byte(payload)), Capabilities: []referenceCapabilityHint{{ID: "batch-read", Version: 1, Contract: contract, Action: "batch-provider.read"}}}
	}
	return f
}
func (f *referenceBatchFixture) write(t *testing.T, ss ...Statement) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.store.Transaction(context.Background(), ss); err != nil {
		t.Fatal(err)
	}
}
func (f *referenceBatchFixture) QueryBatch(ctx context.Context, qs []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
	f.calls.Add(1)
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]rhiza.QueryResponse, 0, len(qs))
	for _, q := range qs {
		if q.Consistency != rhiza.ConsistencyLinearizable {
			return nil, errors.New("non-strong final SQL")
		}
		r, err := f.store.db.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}
func (f *referenceBatchFixture) check(id string) UserActionCheck {
	return UserActionCheck{UserID: f.hints.UserID, OrganizationID: f.hints.OrganizationID, ProviderID: "batch-provider", ResourceType: "item", ResourceID: id, ActionID: "batch-provider.read", Consistency: ReadStrong}
}
func mustReferencePlan(t *testing.T, f *referenceBatchFixture, checks []UserActionCheck, c *referenceCandidateHint) *referenceAuthorizationPlan {
	t.Helper()
	p, err := buildReferenceAuthorizationPlan(checks, &f.hints, c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReferenceFinalBatchRechecksPreparedSecurityHints(t *testing.T) {
	for _, tc := range []struct{ name, sql string }{
		{"identity-remap", "UPDATE user_identities SET user_id='conalog-grant' WHERE provider='batch-fixture'"},
		{"user-disabled", "UPDATE users SET active=0 WHERE id=?"},
		{"membership-inactive", "UPDATE organization_memberships SET status='inactive' WHERE id='batch-member'"},
		{"provider-disabled", "UPDATE service_providers SET active=0 WHERE id='batch-provider'"},
		{"PEP-disabled", "UPDATE provider_pep_clients SET lifecycle='disabled',policy_revision=policy_revision+1 WHERE pep_client_id='batch-pep'"},
		{"PEP-mode", "UPDATE provider_pep_clients SET authorization_mode='application',policy_revision=policy_revision+1 WHERE pep_client_id='batch-pep'"},
		{"PEP-revision", "UPDATE provider_pep_clients SET policy_revision=policy_revision+1 WHERE pep_client_id='batch-pep'"},
		{"PEP-expiry", "UPDATE provider_pep_clients SET valid_until='2000-01-01T00:00:00Z' WHERE pep_client_id='batch-pep'"},
		{"catalog-removed", "DELETE FROM provider_http_capability_active WHERE provider_id='batch-provider'"},
		{"capability-disabled", `UPDATE provider_http_capability_sets SET canonical_json=json_set(canonical_json,'$.capabilities[0].enabled',json('false')) WHERE provider_id='batch-provider'`},
		{"capability-contract", `UPDATE provider_http_capability_sets SET canonical_json=json_set(canonical_json,'$.capabilities[0].contractDigest','changed') WHERE provider_id='batch-provider'`},
		{"catalog-content-with-stale-digests", `UPDATE provider_http_capability_sets SET canonical_json=json_set(canonical_json,'$.capabilities[0].pathTemplate','/changed') WHERE provider_id='batch-provider'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReferenceBatchFixture(t, "http")
			p := mustReferencePlan(t, f, []UserActionCheck{f.check("a")}, nil)
			if r, e := p.execute(context.Background(), f); e != nil || len(r) != 1 || !r[0].Allowed {
				t.Fatal("initial prepared grant failed")
			}
			stmt := Statement{SQL: tc.sql}
			if strings.Contains(tc.sql, "?") {
				stmt.Args = []any{f.hints.UserID}
			}
			f.write(t, stmt)
			if r, e := p.execute(context.Background(), f); e == nil || r != nil {
				t.Fatal("stale prepared security hint returned decisions")
			}
		})
	}
}
func TestReferenceFinalBatchGRPCCatalogAndRevoke(t *testing.T) {
	f := newReferenceBatchFixture(t, "grpc")
	p := mustReferencePlan(t, f, []UserActionCheck{f.check("a")}, nil)
	if r, e := p.execute(context.Background(), f); e != nil || !r[0].Allowed {
		t.Fatal("gRPC catalog guard failed")
	}
	f.write(t, Statement{SQL: "UPDATE role_bindings SET state='revoked' WHERE id='binding-a'"})
	if r, e := p.execute(context.Background(), f); e != nil || r[0].Allowed {
		t.Fatal("final RBAC did not observe revoke")
	}
	f.write(t, Statement{SQL: "DELETE FROM provider_grpc_capability_active WHERE provider_id='batch-provider'"})
	if r, e := p.execute(context.Background(), f); e == nil || r != nil {
		t.Fatal("stale gRPC catalog returned decisions")
	}
}
func TestReferenceFinalBatchLargeUTF8Catalog(t *testing.T) {
	f := newReferenceBatchFixture(t, "http")
	// Stage small arguments and prepare from small cells as the real native
	// runtime requires; a giant fixture arg/cell must not bypass those limits.
	for remaining := 20000; remaining > 0; {
		n := min(remaining, 3000)
		f.write(t, Statement{SQL: `UPDATE provider_http_capability_sets SET canonical_json=json_set(canonical_json,'$.description',COALESCE(json_extract(canonical_json,'$.description'),'')||?)`, Args: []any{strings.Repeat("가🌱", n)}})
		remaining -= n
	}
	var canonical strings.Builder
	for start := 1; ; start += 15000 {
		rows, err := f.store.Query(context.Background(), ReadLocal, "SELECT substr(canonical_json,?,15000) AS payload FROM provider_http_capability_sets", start)
		if err != nil || len(rows) != 1 {
			t.Fatalf("chunked catalog preparation failed: %v", err)
		}
		payload := rowString(rows[0], "payload")
		if payload == "" {
			break
		}
		canonical.WriteString(payload)
	}
	if canonical.Len() <= 60000 {
		t.Fatal("fixture did not exceed a single-cell budget")
	}
	f.hints.Catalog.CanonicalDigest = digestBytes([]byte(canonical.String()))
	p := mustReferencePlan(t, f, []UserActionCheck{f.check("a")}, nil)
	if r, e := p.execute(context.Background(), f); e != nil || len(r) != 1 || !r[0].Allowed {
		t.Fatalf("bounded multi-cell UTF-8 catalog failed: %v", e)
	}
}
func TestReferenceFinalBatchApplicationReadinessAndClientBinding(t *testing.T) {
	f := newReferenceBatchFixture(t, "")
	app, client := "batch-app", "batch-login"
	f.write(t,
		Statement{SQL: "INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,rauthy_client_id,created_by_user_id,created_at,updated_at) VALUES('batch-app','conalog-grant','batch-app','Batch','confidential','server',1,'auto_approve',1,'ready','batch-login','conalog-grant','now','now')"},
		Statement{SQL: "INSERT INTO application_actions(application_id,action_id) VALUES('batch-app','batch-provider.read')"},
		Statement{SQL: "UPDATE provider_pep_clients SET authorization_mode='application',application_id='batch-app',policy_revision=policy_revision+1 WHERE pep_client_id='batch-pep'"},
	)
	f.hints.ApplicationID, f.hints.ApplicationClientID = &app, &client
	f.hints.PEP.AuthorizationMode, f.hints.PEP.ApplicationID = "application", app
	f.hints.PEP.PolicyRevision++
	c := f.check("a")
	c.ApplicationID = &app
	p := mustReferencePlan(t, f, []UserActionCheck{c}, nil)
	if r, e := p.execute(context.Background(), f); e != nil || len(r) != 1 || !r[0].Allowed {
		t.Fatalf("application final batch failed: %v", e)
	}
	for _, sql := range []string{
		"UPDATE applications SET provisioning_status='unprovisioned' WHERE id='batch-app'",
		"UPDATE applications SET provisioning_status='ready',rauthy_client_id='different-client' WHERE id='batch-app'",
	} {
		f.write(t, Statement{SQL: sql})
		if r, e := p.execute(context.Background(), f); e == nil || r != nil {
			t.Fatal("stale application readiness/client binding returned decisions")
		}
	}
	other := "other-app"
	f.hints.ApplicationID = &other
	c.ApplicationID = &other
	if _, e := buildReferenceAuthorizationPlan([]UserActionCheck{c}, &f.hints, nil); e == nil {
		t.Fatal("configured PEP application mismatch admitted")
	}
}
func TestReferenceFinalBatchCandidateHintsAndEmptyUserChecks(t *testing.T) {
	f := newReferenceBatchFixture(t, "")
	p := mustReferencePlan(t, f, []UserActionCheck{f.check("a")}, &referenceCandidateHint{ProviderID: "batch-provider", OrganizationID: "conalog-grant", ResourceType: "item", IDs: []string{"a"}})
	if r, e := p.execute(context.Background(), f); e != nil || !r[0].Allowed {
		t.Fatal("candidate guard failed")
	}
	f.write(t, Statement{SQL: "UPDATE role_bindings SET state='active' WHERE id='binding-b'"})
	if r, e := p.execute(context.Background(), f); e == nil || r != nil {
		t.Fatal("changed candidate hints were silently reused")
	}
	empty := mustReferencePlan(t, f, nil, nil)
	if r, e := empty.execute(context.Background(), f); e != nil || r == nil || len(r) != 0 {
		t.Fatal("valid empty user batch failed")
	}
	f.write(t, Statement{SQL: "UPDATE provider_pep_clients SET lifecycle='disabled' WHERE pep_client_id='batch-pep'"})
	if r, e := empty.execute(context.Background(), f); e == nil || r != nil {
		t.Fatal("empty batch skipped policy recheck")
	}
}

type referenceBatchFunc func(context.Context, []rhiza.QueryRequest) ([]rhiza.QueryResponse, error)

func (f referenceBatchFunc) QueryBatch(c context.Context, q []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
	return f(c, q)
}
func TestReferenceFinalBatchNoPartialFallbackOrRetry(t *testing.T) {
	f := newReferenceBatchFixture(t, "")
	p := mustReferencePlan(t, f, []UserActionCheck{f.check("a")}, nil)
	sentinel := errors.New("official batch generation/admission unavailable")
	calls := 0
	fail := referenceBatchFunc(func(context.Context, []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
		calls++
		return []rhiza.QueryResponse{{}}, sentinel
	})
	if r, e := p.execute(context.Background(), fail); !errors.Is(e, sentinel) || r != nil || calls != 1 {
		t.Fatal("batch error retried or partial decisions leaked")
	}
	for _, bad := range []string{"missing-result", "bad-row", "bad-index", "missing-flag"} {
		t.Run(bad, func(t *testing.T) {
			engine := referenceBatchFunc(func(ctx context.Context, q []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
				r, e := f.QueryBatch(ctx, q)
				if e != nil {
					return nil, e
				}
				last := len(r) - 1
				switch bad {
				case "missing-result":
					return r[:last], nil
				case "bad-row":
					r[last].Rows[0] = nil
				case "bad-index":
					r[last].Rows[0][0] = float64(0.5)
				case "missing-flag":
					r[last].Columns[1] = "unexpected"
				}
				return r, nil
			})
			if r, e := p.execute(context.Background(), engine); e == nil || r != nil {
				t.Fatal("malformed official result admitted")
			}
		})
	}
	// AppliedSlot is deliberately NOT used as a new generation/snapshot proof.
	varied := referenceBatchFunc(func(ctx context.Context, q []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
		r, e := f.QueryBatch(ctx, q)
		for i := range r {
			r[i].AppliedSlot = uint64(i + 1)
		}
		return r, e
	})
	if r, e := p.execute(context.Background(), varied); e != nil || !r[0].Allowed {
		t.Fatal("domain plan invented AppliedSlot equality proof")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := f.calls.Load()
	if _, e := p.execute(ctx, f); !errors.Is(e, context.Canceled) || f.calls.Load() != before {
		t.Fatal("canceled plan called backend")
	}
}
func TestReferenceFinalBatchBoundsAndStrongOnly(t *testing.T) {
	f := newReferenceBatchFixture(t, "")
	checks := make([]UserActionCheck, 1000)
	for i := range checks {
		checks[i] = f.check("a")
	}
	p := mustReferencePlan(t, f, checks, nil)
	if len(p.chunks) != 12 || len(p.queries) != 14 {
		t.Fatal("1000 checks must use12chunks plus identity/PEP guards")
	}
	for _, q := range p.queries {
		if q.Consistency != rhiza.ConsistencyLinearizable {
			t.Fatal("final SQL downgraded")
		}
	}
	for _, mode := range []string{ReadLocal, ReadPreferStrong} {
		c := f.check("a")
		c.Consistency = mode
		if _, e := buildReferenceAuthorizationPlan([]UserActionCheck{c}, &f.hints, nil); e == nil {
			t.Fatal("local/fallback mode admitted")
		}
	}
	c := f.check("a")
	c.UserID = "other"
	if _, e := buildReferenceAuthorizationPlan([]UserActionCheck{c}, &f.hints, nil); e == nil {
		t.Fatal("principal mixing admitted")
	}
	if _, e := buildReferenceAuthorizationPlan(make([]UserActionCheck, maxReferencePlanChecks+1), nil, nil); e == nil {
		t.Fatal("unbounded checks admitted")
	}
	raw := &referenceAuthorizationPlan{}
	for range maxReferencePlanQueries {
		if _, e := raw.add("SELECT 1", nil); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := raw.add("SELECT 1", nil); e == nil {
		t.Fatal("unbounded queries admitted")
	}
	if _, e := (&referenceAuthorizationPlan{}).add("SELECT ?", []any{strings.Repeat("x", maxReferencePlanBytes+1)}); e == nil {
		t.Fatal("unbounded plan bytes admitted")
	}
	if _, e := (&referenceAuthorizationPlan{}).add("SELECT ?", []any{uint64(math.MaxInt64) + 1}); e == nil {
		t.Fatal("unsigned overflow converted")
	}
}
func TestReferenceFinalBatchConcurrentPolicySwapNeverCombinesChunks(t *testing.T) {
	f := newReferenceBatchFixture(t, "")
	checks := make([]UserActionCheck, 180)
	for i := range checks {
		id := "a"
		if i >= 90 {
			id = "b"
		}
		checks[i] = f.check(id)
	}
	p := mustReferencePlan(t, f, checks, nil)
	// Establish the counterexample: independent chunks can BOTH allow across an
	// atomic policy swap although the complete conjunction is never authorized.
	first, e := f.store.EvaluateUserActions(context.Background(), checks[:90])
	if e != nil {
		t.Fatal(e)
	}
	f.write(t, Statement{SQL: "UPDATE role_bindings SET state=CASE id WHEN 'binding-a' THEN 'disabled' ELSE 'active' END WHERE id IN ('binding-a','binding-b')"})
	second, e := f.store.EvaluateUserActions(context.Background(), checks[90:])
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range append(first, second...) {
		if !r.Allowed {
			t.Fatal("counterexample was not established")
		}
	}
	writerErr := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 12; i++ {
			f.mu.Lock()
			_, err := f.store.Execute(context.Background(), requestID(), Statement{SQL: "UPDATE role_bindings SET state=CASE WHEN state='active' THEN 'disabled' ELSE 'active' END WHERE id IN ('binding-a','binding-b')"})
			f.mu.Unlock()
			if err != nil {
				writerErr <- err
				return
			}
		}
	}()
	defer func() { <-done }()
	for range 12 {
		r, e := p.execute(context.Background(), f)
		if e != nil {
			t.Fatal(e)
		}
		all := true
		for _, v := range r {
			all = all && v.Allowed
		}
		if all {
			t.Fatal("mixed-snapshot AND admitted")
		}
	}
	<-done
	select {
	case err := <-writerErr:
		t.Fatal(err)
	default:
	}
}
func TestReferenceFinalBatchExpiryAtReturn(t *testing.T) {
	f := newReferenceBatchFixture(t, "")
	expiry := time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
	f.write(t, Statement{SQL: "UPDATE provider_pep_clients SET valid_until=? WHERE pep_client_id='batch-pep'", Args: []any{expiry}})
	f.hints.PEP.ValidUntil = &expiry
	p := mustReferencePlan(t, f, []UserActionCheck{f.check("a")}, nil)
	engine := referenceBatchFunc(func(ctx context.Context, qs []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
		r, e := f.QueryBatch(ctx, qs)
		expired := time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
		p.pep.ValidUntil = &expired
		return r, e
	})
	if r, e := p.execute(context.Background(), engine); e == nil || r != nil {
		t.Fatal("expired PEP result published")
	}
}
