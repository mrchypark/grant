package grant

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/client"
)

type referenceFixtureEngine struct {
	sqlEngine
	batch referenceQueryBatch
}

type referenceOutcomeEngine struct {
	queryCalls, migrateCalls, executeCalls, closeCalls int
	failure                                            error
}

type referenceQueryHookEngine struct {
	referenceEngine
	after func(rhiza.QueryRequest)
}

func (e *referenceQueryHookEngine) Query(ctx context.Context, q rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	r, err := e.referenceEngine.Query(ctx, q)
	if err == nil {
		e.after(q)
	}
	return r, err
}
func TestReferenceRuntimeManagementActorRemapBetweenAuthenticateAndAuthorization(t *testing.T) {
	ctx, s := managementFixture(t, "mgmt-org")
	f := &referenceBatchFixture{store: s.store}
	s.store.db = referenceFixtureEngine{sqlEngine: s.store.db, batch: f}
	s.cfg.Database.ReferenceSQL = &referenceSQLConfig{}
	s.store.cfg.Database.ReferenceSQL = s.cfg.Database.ReferenceSQL
	// Both users independently have complete permission+consent. The failure
	// must be actor incoherence, not a conveniently unprivileged replacement.
	f.write(t,
		Statement{SQL: "INSERT INTO users(id,display_name,active,created_at) VALUES('actor-b','Synthetic B',1,'now')"},
		Statement{SQL: "INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('member-b','mgmt-org','actor-b','member','active','now','now')"},
		Statement{SQL: "INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES('binding-b','user','actor-b','mgmt-org','grant-management','platform','grant','role-mgmt','active','owner','now','now')"},
		Statement{SQL: "INSERT INTO application_grants(id,user_id,application_id,organization_id,status,consented_at,created_at,updated_at) VALUES('consent-b','actor-b','app-1','mgmt-org','active','now','now','now')"},
		Statement{SQL: "INSERT INTO application_grant_actions(application_grant_id,action_id) VALUES('consent-b','grant-management.admin.provider.create')"},
	)
	var changed atomic.Bool
	s.store.db = &referenceQueryHookEngine{referenceEngine: s.store.db.(referenceEngine), after: func(q rhiza.QueryRequest) {
		if strings.Contains(q.SQL, "JOIN user_identities") && changed.CompareAndSwap(false, true) {
			f.write(t, Statement{SQL: "UPDATE user_identities SET user_id='actor-b' WHERE user_id='owner'"})
		}
	}}
	if actor, e := s.AuthorizePlatformManagement(ctx, "tok", "mgmt-org", "admin.provider.create"); e == nil || actor != "" || !changed.Load() {
		t.Fatal("authorized B returned previously authenticated actor A")
	}
}

func (e *referenceOutcomeEngine) Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	e.queryCalls++
	return rhiza.QueryResponse{}, errors.New("schema has not migrated")
}
func (e *referenceOutcomeEngine) Migrate(context.Context, []rhiza.Migration) error {
	e.migrateCalls++
	return e.failure
}
func (e *referenceOutcomeEngine) Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	e.executeCalls++
	return rhiza.ExecuteResponse{}, e.failure
}
func (e *referenceOutcomeEngine) Close() error { e.closeCalls++; return nil }
func TestReferenceRuntimeMigrationFirstUnknownAndNoOuterRetries(t *testing.T) {
	for _, failure := range []error{&client.MigrationOutcomeUnknownError{Cause: errors.New("lost response")}, rhiza.ErrNotReady} {
		engine := &referenceOutcomeEngine{failure: failure}
		s := &Store{db: engine, cfg: Config{Database: DatabaseConfig{ReferenceSQL: &referenceSQLConfig{}}}}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := s.Migrate(ctx)
		cancel()
		if !errors.Is(err, failure) || engine.migrateCalls != 1 || engine.queryCalls != 0 {
			t.Fatalf("migration was prefaced/retried or error changed: calls=%d queries=%d err=%v", engine.migrateCalls, engine.queryCalls, err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, err = s.Execute(ctx, "exact-original", Statement{SQL: "SELECT 1"})
		cancel()
		if !errors.Is(err, failure) || engine.executeCalls != 1 {
			t.Fatal("reference Execute error retried or changed")
		}
		if err := s.Close(); err != nil || engine.closeCalls != 1 {
			t.Fatal("SQL client resource not closed once")
		}
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(503) }))
	defer server.Close()
	cfg := referenceSQLConfig{ServiceURL: server.URL, SQLCredentialFile: referenceCredentialFixture(t, strings.Repeat("s", 40)), RequestTimeout: time.Second}
	engine, e := openReferenceEngine(cfg, SecurityConfig{})
	if e != nil {
		t.Fatal(e)
	}
	if e = engine.Close(); e != nil || calls.Load() != 0 {
		t.Fatal("closing SQL client contacted/controlled the remote host")
	}
}

func (e referenceFixtureEngine) QueryBatch(ctx context.Context, q []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
	return e.batch.QueryBatch(ctx, q)
}
func referenceRuntimeFixture(t *testing.T) (*referenceBatchFixture, *Service) {
	f := newReferenceBatchFixture(t, "")
	f.store.db = referenceFixtureEngine{sqlEngine: f.store.db, batch: f}
	f.store.cfg.Database.ReferenceSQL = &referenceSQLConfig{}
	f.store.cfg.Database.RuntimeMode = "reference-sql"
	f.store.cfg.Auth = AuthConfig{ProviderMode: "goauthy", Goauthy: &GoauthyConfig{}}
	f.store.cfg.Security.HTTPCapabilityPEPClientID = "batch-pep"
	return f, NewService(f.store.cfg, f.store)
}
func TestReferenceRuntimeFinalReadPlanRechecksAndHasNoLocalProof(t *testing.T) {
	f, s := referenceRuntimeFixture(t)
	identity := ExternalIdentity{Provider: "batch-fixture", ExternalUserID: "synthetic-reader", Active: true}
	ctx := WithTrustedGatewayIdentity(context.Background(), identity)
	checks := make([]ApplicationAuthorizationCheck, 200)
	for i := range checks {
		checks[i] = ApplicationAuthorizationCheck{Action: "batch-provider.read", Resource: AuthorizationResource{ProviderID: "batch-provider", ResourceType: "item", ID: "a"}}
	}
	r, err := s.UserBatchCheck(ctx, "", "conalog-grant", "batch-provider", checks)
	if err != nil || len(r.Results) != 200 {
		t.Fatalf("full runtime packed200 failed: %v", err)
	}
	for _, d := range r.Results {
		if !d.Allowed {
			t.Fatal("unexpected fixture denial")
		}
	}
	if f.calls.Load() != 1 {
		t.Fatal("final snapshot split/retried")
	}
	base := f.store.db.(referenceFixtureEngine)
	base.batch = referenceBatchFunc(func(c context.Context, q []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
		f.write(t, Statement{SQL: "UPDATE provider_pep_clients SET policy_revision=policy_revision+1 WHERE pep_client_id='batch-pep'"})
		return f.QueryBatch(c, q)
	})
	f.store.db = base
	if r, e := s.UserBatchCheck(ctx, "", "conalog-grant", "batch-provider", checks); e == nil || r.Results != nil {
		t.Fatal("changed PEP hint escaped final same-snapshot recheck")
	}
}
func TestReferenceRuntimePreparationCannotMutateOrIgnoreReadError(t *testing.T) {
	f, s := referenceRuntimeFixture(t)
	_, err := referenceAuthorizationRead(context.Background(), s, func(ctx context.Context) (bool, error) {
		_, _ = f.store.Query(ctx, ReadLocal, "SELECT 1")
		_, _ = f.store.Exec(ctx, "UPDATE users SET active=0")
		return true, nil
	})
	if err == nil {
		t.Fatal("ignored mutation attempt allowed a decision")
	}
	_, err = referenceAuthorizationRead(context.Background(), s, func(ctx context.Context) (bool, error) {
		_, _ = f.store.Query(ctx, ReadStrong, "SELECT missing_column FROM missing_table")
		_, _ = f.store.Query(ctx, ReadStrong, "SELECT 1")
		return true, nil
	})
	if err == nil {
		t.Fatal("ignored preparation read error allowed a decision")
	}
	for _, arg := range []any{uint64(math.MaxInt64) + 1, func() *uint64 { v := uint64(math.MaxInt64) + 1; return &v }()} {
		calls := f.calls.Load()
		_, err = referenceAuthorizationRead(context.Background(), s, func(ctx context.Context) (bool, error) {
			_, _ = f.store.Query(ctx, ReadStrong, "SELECT ?", arg)
			_, _ = f.store.Query(ctx, ReadStrong, "SELECT 1")
			return true, nil
		})
		if err == nil || f.calls.Load() != calls {
			t.Fatal("ignored argument conversion error reached final allow/batch")
		}
	}
}

func TestReferenceRuntimeConfiguredPEPExpiryAtReturnAndRevocationRace(t *testing.T) {
	for _, kind := range []string{"expired-at-return", "disabled-before-final", "mode-before-final"} {
		t.Run(kind, func(t *testing.T) {
			f, s := referenceRuntimeFixture(t)
			if kind == "expired-at-return" {
				expires := time.Now().Add(2 * time.Second).UTC().Format(time.RFC3339Nano)
				f.write(t, Statement{SQL: "UPDATE provider_pep_clients SET valid_until=? WHERE pep_client_id='batch-pep'", Args: []any{expires}})
				base := f.store.db.(referenceFixtureEngine)
				base.batch = referenceBatchFunc(func(ctx context.Context, q []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
					r, e := f.QueryBatch(ctx, q)
					deadline, _ := time.Parse(time.RFC3339Nano, expires)
					timer := time.NewTimer(time.Until(deadline) + time.Millisecond)
					defer timer.Stop()
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-timer.C:
					}
					return r, e
				})
				f.store.db = base
			} else {
				base := f.store.db.(referenceFixtureEngine)
				base.batch = referenceBatchFunc(func(ctx context.Context, q []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
					set := "lifecycle='disabled'"
					if kind == "mode-before-final" {
						set = "authorization_mode='application'"
					}
					f.write(t, Statement{SQL: "UPDATE provider_pep_clients SET " + set + ",policy_revision=policy_revision+1 WHERE pep_client_id='batch-pep'"})
					return f.QueryBatch(ctx, q)
				})
				f.store.db = base
			}
			ctx := WithTrustedGatewayIdentity(context.Background(), ExternalIdentity{Provider: "batch-fixture", ExternalUserID: "synthetic-reader", Active: true})
			check := ApplicationAuthorizationCheck{Action: "batch-provider.read", Resource: AuthorizationResource{ProviderID: "batch-provider", ResourceType: "item", ID: "a"}}
			r, e := s.UserBatchCheck(ctx, "", "conalog-grant", "batch-provider", []ApplicationAuthorizationCheck{check})
			if e == nil || r.Results != nil {
				t.Fatal("actual configured PEP expiry/revocation was not failclosed")
			}
		})
	}
}
func TestReferenceRuntimeObservedValuesAreDetachedAndExpiryChecked(t *testing.T) {
	f, s := referenceRuntimeFixture(t)
	_, err := referenceAuthorizationRead(context.Background(), s, func(ctx context.Context) (bool, error) {
		r, e := f.store.QueryRaw(ctx, ReadStrong, "SELECT 'original' AS value")
		if e != nil {
			return false, e
		}
		r.Rows[0][0] = "mutated"
		return true, nil
	})
	if err != nil {
		t.Fatalf("callback modified captured authority data: %v", err)
	}
	_, err = referenceAuthorizationRead(context.Background(), s, func(ctx context.Context) (bool, error) {
		_, e := f.store.Query(ctx, ReadStrong, "SELECT 1")
		referenceScope(ctx).expires = append(referenceScope(ctx).expires, time.Now().Add(-time.Second))
		return true, e
	})
	if err == nil {
		t.Fatal("expired authority result returned")
	}
}

func TestReferenceRuntimeAgreementExpiryWithoutPolicyWrite(t *testing.T) {
	for _, kind := range []string{"before-final-snapshot", "after-final-read", "lookup"} {
		t.Run(kind, func(t *testing.T) {
			f, s := referenceRuntimeFixture(t)
			expires := time.Now().Add(time.Second).UTC().Format(agreementTimeLayout)
			f.write(t,
				Statement{SQL: "INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,ends_at,created_at,updated_at) VALUES('reference-expiry','delegation','conalog-grant','conalog-grant','active','Synthetic expiry',?,'now','now')", Args: []any{expires}},
				Statement{SQL: "UPDATE role_bindings SET agreement_id='reference-expiry' WHERE id='binding-a'"},
			)
			base := f.store.db.(referenceFixtureEngine)
			base.batch = referenceBatchFunc(func(ctx context.Context, q []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
				wait := func() error {
					end, _ := time.Parse(agreementTimeLayout, expires)
					timer := time.NewTimer(time.Until(end) + time.Millisecond)
					defer timer.Stop()
					select {
					case <-timer.C:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				if kind == "before-final-snapshot" {
					if err := wait(); err != nil {
						return nil, err
					}
				}
				r, e := f.QueryBatch(ctx, q)
				if kind != "before-final-snapshot" {
					if err := wait(); err != nil {
						return nil, err
					}
				}
				return r, e
			})
			f.store.db = base
			if kind == "lookup" {
				r, e := s.LookupResources(context.Background(), AuthorizationSubject{SubjectType: "user", ID: f.hints.UserID, OrganizationID: f.hints.OrganizationID}, "batch-provider", "item", "batch-provider.read", nil, nil, ReadStrong)
				if e == nil || r.ResourceIDs != nil {
					t.Fatal("expired agreement lookup returned resources")
				}
			} else {
				check := AuthorizationCheck{Subject: AuthorizationSubject{SubjectType: "user", ID: f.hints.UserID, OrganizationID: f.hints.OrganizationID}, Action: "batch-provider.read", Resource: AuthorizationResource{ProviderID: "batch-provider", ResourceType: "item", ID: "a"}}
				r, e := s.CheckAuthorizations(context.Background(), []AuthorizationCheck{check}, ReadStrong)
				if e == nil || r != nil {
					t.Fatal("agreement expiry without a policy write returned authorization")
				}
			}
		})
	}
}

func TestReferenceRuntimeManagementFallbackModeAndReturnedActorCoherent(t *testing.T) {
	for _, kind := range []string{"missing-policy-created", "application-to-user", "identity-remapped"} {
		t.Run(kind, func(t *testing.T) {
			ctx, s := managementFixture(t, "mgmt-org")
			f := &referenceBatchFixture{store: s.store}
			s.store.db = referenceFixtureEngine{sqlEngine: s.store.db, batch: f}
			s.cfg.Database.ReferenceSQL = &referenceSQLConfig{}
			s.store.cfg.Database.ReferenceSQL = s.cfg.Database.ReferenceSQL
			s.cfg.Security.HTTPCapabilityPEPClientID = "management-pep"
			if kind != "missing-policy-created" {
				mode := "application"
				if _, e := s.store.UpsertProviderPepClient(ctx, "grant-management", "management-pep", "owner", UpsertProviderPepClient{Lifecycle: "active", AuthorizationMode: &mode}); e != nil {
					t.Fatal(e)
				}
			}
			if actor, e := s.AuthorizePlatformManagement(ctx, "tok", "mgmt-org", "admin.provider.create"); e != nil || actor != "owner" {
				t.Fatalf("initial application management actor failed: %v", e)
			}
			base := s.store.db.(referenceFixtureEngine)
			base.batch = referenceBatchFunc(func(ctx context.Context, q []rhiza.QueryRequest) ([]rhiza.QueryResponse, error) {
				switch kind {
				case "identity-remapped":
					f.write(t, Statement{SQL: "INSERT INTO users(id,display_name,active,created_at) VALUES('different-actor','Different',1,'now')"}, Statement{SQL: "UPDATE user_identities SET user_id='different-actor' WHERE user_id='owner'"})
				case "missing-policy-created":
					mode := "user"
					if _, e := s.store.UpsertProviderPepClient(ctx, "grant-management", "management-pep", "owner", UpsertProviderPepClient{Lifecycle: "active", AuthorizationMode: &mode}); e != nil {
						t.Fatal(e)
					}
				case "application-to-user":
					f.write(t, Statement{SQL: "UPDATE provider_pep_clients SET authorization_mode='user',policy_revision=policy_revision+1 WHERE pep_client_id='management-pep'"})
				}
				return f.QueryBatch(ctx, q)
			})
			s.store.db = base
			if actor, e := s.AuthorizePlatformManagement(ctx, "tok", "mgmt-org", "admin.provider.create"); e == nil || actor != "" {
				t.Fatal("obsolete management mode or actor returned after final snapshot")
			}
		})
	}
}

// Real official SDK admission tests, not a server/snapshot qualification. The
// HTTP observer always503s; reaching it proves local typed request limits only.
func TestReferenceOfficialSDKPacked19920010001250AndExactWireBounds(t *testing.T) {
	var calls atomic.Int32
	var bodyBytes atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		n, _ := io.Copy(io.Discard, r.Body)
		bodyBytes.Store(n)
		w.WriteHeader(503)
	}))
	defer server.Close()
	c, err := client.NewManagedBearer([]string{server.URL}, strings.Repeat("s", 40), nil, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f := newReferenceBatchFixture(t, "http")
	for _, n := range []int{199, 200, 1000, 1250} {
		checks := make([]UserActionCheck, n)
		for i := range checks {
			checks[i] = f.check("a")
		}
		p := mustReferencePlan(t, f, checks, nil)
		before := calls.Load()
		_, err = c.QueryBatch(context.Background(), p.queries)
		if !errors.Is(err, client.ErrReadUnavailable) || calls.Load() != before+1 {
			t.Fatalf("packed%d did not fit one actualSDKrequest: %v", n, err)
		}
		t.Logf("packed checks=%d SQLs=%d actual SDK wire bytes=%d", n, len(p.queries), bodyBytes.Load())
	}
	qs := []rhiza.QueryRequest{{SQL: "SELECT 1", Args: make([]any, 500)}, {SQL: "SELECT 1", Args: make([]any, 499)}}
	before := calls.Load()
	_, _ = c.QueryBatch(context.Background(), qs)
	if calls.Load() != before+1 {
		t.Fatal("official999 aggregate args did not reach wire")
	}
	qs[1].Args = make([]any, 500)
	before = calls.Load()
	_, err = c.QueryBatch(context.Background(), qs)
	if err == nil || calls.Load() != before {
		t.Fatal("official1000 aggregate args sent")
	}
	qs = []rhiza.QueryRequest{{SQL: "SELECT ?", Args: []any{"x"}}}
	_, _ = c.QueryBatch(context.Background(), qs)
	overhead := int(bodyBytes.Load()) - 1
	for _, target := range []int{(1 << 20) - 1, 1 << 20, (1 << 20) + 1} {
		qs[0].Args = []any{strings.Repeat("x", target-overhead)}
		before = calls.Load()
		_, err = c.QueryBatch(context.Background(), qs)
		if target <= 1<<20 {
			if calls.Load() != before+1 || bodyBytes.Load() != int64(target) {
				t.Fatalf("wire%d rejected early: %v", target, err)
			}
		} else if err == nil || calls.Load() != before {
			t.Fatal("oversized official tagged wire sent")
		}
	}
}

// Opt-in LOCAL ONLY actual official reference-host service. Execution owner
// must supply an exclusive fresh disposable namespace/database and SQL token.
// The endpoint is loopback forwarded; no cloud or production fallback exists.
func TestReferenceServiceIntegration(t *testing.T) {
	if os.Getenv("GRANT_REFERENCE_INTEROP") != "1" {
		t.Skip("requires owned fresh reference-host namespace, loopback SQL service and SQL-only credential file")
	}
	origin, file := os.Getenv("GRANT_REFERENCE_TEST_SQL_URL"), os.Getenv("GRANT_REFERENCE_TEST_SQL_CREDENTIAL_FILE")
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") || file == "" {
		t.Fatal("explicit owned loopback reference service and SQL credential file required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cfg := Config{Database: DatabaseConfig{ReferenceSQL: &referenceSQLConfig{ServiceURL: origin, SQLCredentialFile: file, RequestTimeout: 30 * time.Second}}}
	var stores [2]*Store
	var errs [2]error
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); stores[i], errs[i] = OpenStore(ctx, cfg) }()
	}
	wg.Wait()
	for i := range 2 {
		if stores[i] != nil {
			t.Cleanup(func() {
				if e := stores[i].Close(); e != nil {
					t.Error("client close failed")
				}
			})
		}
		if errs[i] != nil {
			t.Fatalf("concurrent official full migration %d failed: %v", i, errs[i])
		}
	}
	f := prepareReferenceBatchFixture(t, stores[0], "http")
	engine := stores[0].db.(referenceQueryBatch)
	for _, n := range []int{199, 200, 1000} {
		checks := make([]UserActionCheck, n)
		for i := range checks {
			checks[i] = f.check("a")
		}
		p := mustReferencePlan(t, f, checks, nil)
		r, e := p.execute(ctx, engine)
		if e != nil || len(r) != n {
			t.Fatalf("actual reference batch%d: %v", n, e)
		}
		for _, d := range r {
			if !d.Allowed {
				t.Fatal("actual reference expectedallow denied")
			}
		}
	}
	if _, e := stores[1].Exec(ctx, "UPDATE role_bindings SET state='revoked' WHERE id='binding-a'"); e != nil {
		t.Fatal(e)
	}
	p := mustReferencePlan(t, f, []UserActionCheck{f.check("a")}, nil)
	if r, e := p.execute(ctx, engine); e != nil || r[0].Allowed {
		t.Fatalf("actual reference revoke failed: %v", e)
	}
	t.Log("actual official SDK: concurrent full migrations + bootstrap + catalog/identity/PEP +199/200/1000 allow +crossclient revoke PASS; synthetic rows retained only in execution-owner disposable namespace for recovery/cleanup")
}
