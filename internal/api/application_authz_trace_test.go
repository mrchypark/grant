package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/grant/internal/grant"
)

func newApplicationTraceFixture(t *testing.T, fetches *atomic.Int64) (http.Handler, *testJWKS) {
	t.Helper()
	ctx := context.Background()
	jwks := newTestJWKS(t, "grant")
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		jwks.server.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(keys.Close)
	cfg := grant.Config{
		Security: grant.SecurityConfig{BootstrapUserID: "fixture-user", AppAuthKey: "fixture-app-key"},
		Auth:     grant.AuthConfig{JWT: grant.JWTConfig{JWKSURL: keys.URL, Issuer: jwks.issuer, Audience: jwks.aud}},
		Database: grant.DatabaseConfig{DataDir: t.TempDir(), DefaultReadConsistency: grant.ReadStrong},
	}
	voter, err := grant.OpenStore(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := voter.Close(); err != nil {
			t.Error(err)
		}
	})
	if err = voter.EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := voter.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,last_seen_at,created_at,updated_at) VALUES('http-user-identity','fixture-user','jwks','','','fixtureuser0001','now','now','now')")
	svc := grant.NewService(cfg, voter)
	if _, err = svc.UpsertServiceProviderAdmin(ctx, grant.ServiceProvider{ID: "operable", Name: "Operable", Active: true}); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.CreateProviderAction(ctx, "operable", grant.Action{ID: "operable.row.read", ProviderID: "operable", Code: "row.read", Name: "Read row", RiskLevel: "low"}); err != nil {
		t.Fatal(err)
	}
	exec("INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES('provider-role','fixture-user','provider-role','Provider role','now','now')")
	exec("INSERT INTO role_actions(role_id,action_id) VALUES('provider-role','operable.row.read')")
	exec("INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,oauth_client_id,created_by_user_id,created_at,updated_at) VALUES('fixture-app','fixture-user','fixture-app','Fixture','confidential','server',1,'auto_approve',1,'ready','fixture-app','fixture-user','now','now')")
	exec("INSERT INTO application_actions(application_id,action_id) VALUES('fixture-app','operable.row.read')")
	for i := 0; i < 100; i++ {
		if i%3 == 1 {
			continue
		}
		id := fmt.Sprintf("row-%03d", 99-i)
		exec("INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES(?,'user','fixture-user','fixture-user','operable','row',?,'provider-role','active','fixture-user','now','now')", id, id)
	}
	return New(svc, false), jwks
}

// Compare complete sequential workloads, not one check versus N decisions.
// Each HTTP request has its own trace. Keep assertions outside the timer.
func TestApplicationAuthzHTTPTrace(t *testing.T) {
	const rounds = 20
	// Change exp per request to bypass token cache without flushing the JWKS cache.
	exp := time.Now().Add(time.Hour)
	var fetches atomic.Int64
	handler, jwks := newApplicationTraceFixture(t, &fetches)
	stats := make(chan map[string]int64, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := grant.StartAuthTrace(r.Context(), "")
		handler.ServeHTTP(w, r.WithContext(ctx))
		stats <- grant.AuthTraceStats(ctx)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 10 * time.Second
	keys := strings.Fields("jwt jwks userinfo identity membership policy db_read db_write db_commit")
	t.Logf("N method rounds p50_ms p95_ms HTTP/round mean_calls/round [%s] mean_sum_us/round [same order]", strings.Join(keys, " "))
	for _, n := range []int{1, 10, 100} {
		var resources, checks, allowed []string
		var want []bool
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("row-%03d", 99-i)
			res := fmt.Sprintf(`{"provider":"operable","type":"row","id":%q}`, id)
			resources = append(resources, res)
			checks = append(checks, `{"action":"operable.row.read","resource":`+res+`}`)
			want = append(want, i%3 != 1)
			if want[i] {
				allowed = append(allowed, id)
			}
		}
		for _, method := range []string{"check", "batch-check", "filter"} {
			bodies := checks
			switch method {
			case "batch-check":
				bodies = []string{`{"checks":[` + strings.Join(checks, ",") + `]}`}
			case "filter":
				bodies = []string{`{"action":"operable.row.read","resources":[` + strings.Join(resources, ",") + `]}`}
			}
			totals := map[string]int64{}
			var samples []time.Duration
			for round := -1; round < rounds; round++ { // discard one warm-up
				before := fetches.Load()
				var traced int64
				var elapsed time.Duration
				for j, body := range bodies {
					req, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/application-authz/"+method, strings.NewReader(body))
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("Content-Type", "application/json")
					exp = exp.Add(time.Second)
					token := jwks.sign(t, "fixtureuser0001", "fixture-app", exp)
					req.Header.Set("Authorization", "Bearer "+token)
					req.Header.Set("X-Grant-App-Auth-Key", "fixture-app-key")
					req.Header.Set("X-Organization-ID", "fixture-user")
					start := time.Now()
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					data, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					elapsed += time.Since(start)
					if err != nil || resp.StatusCode != 200 {
						t.Fatalf("%s n=%d status=%d readErr=%v", method, n, resp.StatusCode, err)
					}
					counts := <-stats
					if counts["jwt"] != 1 || counts["db_read"] == 0 {
						t.Fatalf("%s n=%d jwt=%d reads=%d", method, n, counts["jwt"], counts["db_read"])
					}
					traced += counts["jwks"]
					if round >= 0 {
						for k, v := range counts {
							totals[k] += v
						}
					}
					var out struct {
						Allowed *bool
						Results []struct{ Allowed *bool }
						IDs     []string `json:"resource_ids"`
					}
					if err := json.Unmarshal(data, &out); err != nil {
						t.Fatal(err)
					}
					switch method {
					case "check":
						if out.Allowed == nil || *out.Allowed != want[j] {
							t.Fatalf("check mismatch index=%d", j)
						}
					case "batch-check":
						if len(out.Results) != n {
							t.Fatalf("batch size=%d want=%d", len(out.Results), n)
						}
						for i, r := range out.Results {
							if r.Allowed == nil || *r.Allowed != want[i] {
								t.Fatalf("batch mismatch index=%d", i)
							}
						}
					case "filter":
						if !slices.Equal(out.IDs, allowed) {
							t.Fatalf("filter membership/order mismatch n=%d", n)
						}
					}
				}
				if got := fetches.Load() - before; got != traced {
					t.Fatalf("jwks requests=%d trace=%d", got, traced)
				}
				if round >= 0 {
					samples = append(samples, elapsed)
				} else {
					t.Logf("warmup n=%d %s jwks=%d", n, method, traced)
				}
			}
			slices.Sort(samples)
			var calls, micros []float64
			for _, key := range keys {
				calls = append(calls, float64(totals[key])/rounds)
				micros = append(micros, float64(totals[key+"_us"])/rounds)
			}
			t.Logf("%d %s %d %.3f %.3f %d %.2f %.2f", n, method, rounds, samples[9].Seconds()*1000, samples[18].Seconds()*1000, len(bodies), calls, micros)
		}
	}
}
