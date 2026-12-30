package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/grant/internal/grant"
)

// TestAgreementTerminationAutoRefresh116 exercises the PATCH service, the store's
// real partition feed and the learner HTTP mux. Only fixture setup writes SQL directly.
// Counts are logical grants (bindings x actions), not projection row counts.
// GRANT_TERMINATION_STRICT_1S=1 also enforces the latency target on an isolated runner.
func TestAgreementTerminationAutoRefresh116(t *testing.T) {
	if testing.Short() {
		t.Skip("116 real agreement writes and HTTP propagation measurements")
	}
	const (
		agreements         = 116
		appKey             = "synthetic-termination-app-key-0123456789"
		target             = time.Second
		convergenceTimeout = 15 * time.Second
	)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := grant.Config{Security: grant.SecurityConfig{BootstrapUserID: "owner", BootstrapUserName: "Owner"}, Database: grant.DatabaseConfig{DataDir: t.TempDir(), DefaultReadConsistency: grant.ReadStrong}}
	st, err := grant.OpenStore(ctx, cfg)
	must(err)
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	must(st.EnsureBootstrapData(ctx))
	svc := grant.NewService(cfg, st)
	exec := func(q string, args ...any) { t.Helper(); _, err := st.Exec(ctx, q, args...); must(err) }
	exec("INSERT INTO organizations(id,name,created_at,updated_at) VALUES('receiver','Receiver','now','now')")
	exec("INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('recipient','receiver','owner','member','active','now','now')")
	agreementID := func(i int) string { return fmt.Sprintf("agreement-%03d", i) }
	var terms []string
	for i := range agreements {
		terms = append(terms, fmt.Sprintf("('%s','delegation','owner','receiver','active','Delegation','now','now')", agreementID(i)))
	}
	exec("INSERT INTO agreements(id,agreement_type,grantor_organization_id,grantee_organization_id,status,title,created_at,updated_at) VALUES " + strings.Join(terms, ","))
	type provider struct {
		id                                                  string
		affected, actions, logical                          int
		learner                                             *grant.PartitionLearner
		server                                              *httptest.Server
		lastAllow, firstDeny, fromStart                     []time.Duration
		allows, unavailable, transportErrors, outsideErrors int
	}
	providers := []*provider{
		{id: "alpha", affected: 116, actions: 61, logical: 101748},
		{id: "beta", affected: 116, actions: 61, logical: 50874},
		{id: "gamma", affected: 114, actions: 49, logical: 34398},
	}
	tokens := map[string]string{}
	// As in TestPartitionScale, seed normalized roles rather than expanding
	// individual grants. Each plant belongs to exactly one agreement.
	for _, p := range providers {
		tokens[p.id] = "synthetic-termination-feed-token-0123456789-" + p.id
		exec("INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES(?,?,1,'now','now')", p.id, p.id)
		exec("INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES(?,'receiver',?,?,'now','now')", p.id, p.id, p.id)
		var actions, edges []string
		for a := range p.actions {
			actions = append(actions, fmt.Sprintf("('%[1]s.report%[2]d.read','%[1]s','report%[2]d.read','Report %[2]d','low',0,'now','now')", p.id, a))
			edges = append(edges, fmt.Sprintf("('%[1]s','%[1]s.report%[2]d.read')", p.id, a))
		}
		exec("INSERT INTO actions(id,provider_id,code,name,risk_level,grantable_to_applications,created_at,updated_at) VALUES " + strings.Join(actions, ","))
		exec("INSERT INTO role_actions(role_id,action_id) VALUES " + strings.Join(edges, ","))
		n := p.logical / p.actions
		for start := 0; start < n; start += 100 {
			var rows []string
			for j := start; j < min(n, start+100); j++ {
				rows = append(rows, fmt.Sprintf("('%[1]s-%[2]d','user','owner','receiver','%[1]s','plant','plant-%[2]d','%[1]s','%[3]s','active','owner','now','now')", p.id, j, agreementID(j%p.affected)))
			}
			exec("INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,agreement_id,state,created_by_user_id,created_at,updated_at) VALUES " + strings.Join(rows, ","))
		}
		_, err := st.RefreshProviderAuthzProjection(ctx, p.id)
		must(err)
	}
	feed, err := st.MultiPartitionHandler(tokens)
	must(err)
	voter := httptest.NewServer(feed)
	t.Cleanup(voter.Close)
	// A complete local ledger count complements one HTTP witness per
	// (agreement, provider). Neither read path requests a fresh snapshot.
	ledger := func(p *provider, want int) {
		t.Helper()
		res, err := p.learner.Query(ctx, "local", `SELECT COUNT(*) FROM provider_authz_projection b
 JOIN provider_authz_projection a ON a.application_id=b.application_id AND a.partition_id=b.partition_id
 WHERE b.partition_id=? AND b.entry_kind='role_binding' AND a.entry_kind='role_action' AND b.allow=1 AND a.allow=1`, p.id)
		must(err)
		if len(res.Rows) != 1 || res.Rows[0][0] != int64(want) {
			t.Fatalf("%s ledger=%v want=%d", p.id, res.Rows, want)
		}
	}
	for _, p := range providers {
		l, err := grant.OpenPartitionLearner(grant.PartitionLearnerConfig{Endpoint: voter.URL + "/partition", ProviderID: p.id, Token: tokens[p.id], LongPollWait: time.Second, RefreshInterval: 100 * time.Millisecond})
		must(err)
		p.learner = l
		t.Cleanup(func() {
			if err := l.Close(); err != nil {
				t.Error(err)
			}
		})
		must(l.Sync(ctx)) // initial load only
		ledger(p, p.logical)
		p.server = httptest.NewServer(newPartitionLearnerMux(p.id, l, 5*time.Second, appKey, "pep-"+p.id))
		t.Cleanup(p.server.Close)
		run, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- l.RunRefresh(run, 0) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil && err != context.Canceled {
				t.Error(err)
			}
		})
	}
	// Only explicit HTTP 200 decisions are observations. A timeout or 503
	// never counts as denial. Each provider is sampled by one worker at a time.
	type observation struct {
		at                 time.Time
		allowed, available bool
	}
	check := func(call context.Context, p *provider, i int, timed bool) (observation, error) {
		data, err := json.Marshal(grant.ProjectionCheckRequest{OrganizationID: "receiver", SubjectType: "user", SubjectID: "owner", ActionID: fmt.Sprintf("%s.report%d.read", p.id, i%p.actions), ResourceType: "plant", ResourceID: fmt.Sprintf("plant-%d", i), Consistency: "local"})
		if err != nil {
			return observation{}, err
		}
		req, err := http.NewRequestWithContext(call, http.MethodPost, p.server.URL+"/partition/check", bytes.NewReader(data))
		if err != nil {
			return observation{}, err
		}
		req.Header.Set("X-Grant-App-Auth-Key", appKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := p.server.Client().Do(req)
		var raw []byte
		if err == nil {
			defer resp.Body.Close()
			raw, err = io.ReadAll(resp.Body)
		}
		at := time.Now()
		if err != nil || resp.StatusCode == http.StatusServiceUnavailable {
			if !timed {
				p.outsideErrors++
			} else if err != nil {
				p.transportErrors++
			} else {
				p.unavailable++
			}
			return observation{at: at}, nil
		}
		if resp.StatusCode != http.StatusOK {
			return observation{}, fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
		}
		var result struct {
			ProviderID string `json:"providerId"`
			Allowed    *bool  `json:"allowed"`
			Slot       uint64 `json:"slot"`
		}
		if json.Unmarshal(raw, &result) != nil || result.ProviderID != p.id || result.Allowed == nil || result.Slot == 0 {
			return observation{}, fmt.Errorf("invalid check response")
		}
		return observation{at: at, allowed: *result.Allowed, available: true}, nil
	}
	const poll = time.Millisecond
	expect := func(p *provider, i int, want bool) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, convergenceTimeout)
		defer cancel()
		for call.Err() == nil {
			o, err := check(call, p, i, false)
			must(err)
			if o.available {
				if o.allowed != want {
					t.Fatalf("%s %s allowed=%v want=%v", p.id, agreementID(i), o.allowed, want)
				}
				return
			}
			time.Sleep(poll)
		}
		t.Fatalf("%s %s no explicit decision", p.id, agreementID(i))
	}
	verify := func(want bool) {
		for _, p := range providers {
			for i := range p.affected {
				expect(p, i, want)
			}
		}
	}
	verify(true)
	status := grant.AgreementStatusTerminated
	var allDenied, lastAnyAllow []time.Duration
	for i := range agreements {
		id := agreementID(i)
		for _, p := range providers {
			if i < p.affected {
				expect(p, i, true)
			}
		}
		start := time.Now()
		a, err := svc.PatchAgreementAuthorized(ctx, "owner", "owner", id, grant.PatchAgreementInput{Status: &status})
		ack := time.Now() // PATCH success includes readback, not the internal storage commit instant.
		must(err)
		if a.ID != id || a.Status != status {
			t.Fatalf("termination not recorded: %s", id)
		}
		deadline := ack.Add(convergenceTimeout)
		call, cancel := context.WithDeadline(ctx, deadline)
		var wg sync.WaitGroup
		var latestAllow, latestDeny time.Duration
		for _, p := range providers {
			if i >= p.affected {
				continue
			}
			wg.Go(func() {
				var last time.Time
				denies := 0
				for call.Err() == nil {
					o, err := check(call, p, i, true)
					if err != nil {
						t.Errorf("%s %s: %v", id, p.id, err)
						return
					}
					if o.at.After(deadline) {
						break
					}
					if o.available {
						if o.allowed {
							if denies != 0 {
								t.Errorf("%s %s reallowed after deny at ack+%s", id, p.id, o.at.Sub(ack))
								return
							}
							last = o.at
							p.allows++
						} else {
							if denies == 0 {
								var delay time.Duration
								if !last.IsZero() {
									delay = last.Sub(ack)
								}
								p.lastAllow = append(p.lastAllow, delay)
								p.firstDeny = append(p.firstDeny, o.at.Sub(ack))
								p.fromStart = append(p.fromStart, o.at.Sub(start))
							}
							denies++
							if denies == 3 {
								return
							}
						}
					}
					time.Sleep(poll)
				}
				t.Errorf("%s %s not converged within %s: denies=%d 503=%d transport=%d", id, p.id, convergenceTimeout, denies, p.unavailable, p.transportErrors)
			})
		}
		wg.Wait()
		cancel()
		if t.Failed() {
			t.FailNow()
		}
		for _, p := range providers {
			if i >= p.affected {
				continue
			}
			latestDeny = max(latestDeny, p.firstDeny[i])
			latestAllow = max(latestAllow, p.lastAllow[i])
		}
		allDenied = append(allDenied, latestDeny)
		if latestAllow > 0 {
			lastAnyAllow = append(lastAnyAllow, latestAllow)
		}
		// Check the full remaining population and recheck earlier denials
		// across subsequent installations, without requesting any sync.
		for _, p := range providers {
			n := p.logical / p.actions
			terminated := min(i+1, p.affected)
			removed := terminated*(n/p.affected) + min(terminated, n%p.affected)
			ledger(p, (n-removed)*p.actions)
			expect(p, terminated-1, false)
			if terminated > 1 {
				expect(p, terminated-2, false)
			}
		}
	}
	verify(false)
	report := func(providerID, metric string, values []time.Duration) int {
		if len(values) == 0 {
			t.Logf("%s %s n=0 (not observed) over_1s=0", providerID, metric)
			return 0
		}
		slices.Sort(values)
		quantile := func(q int) time.Duration { return values[(len(values)*q-1)/100] }
		over := 0
		for _, v := range values {
			if v > target {
				over++
			}
		}
		t.Logf("%s %s n=%d p50=%s p95=%s p99=%s max=%s over_1s=%d", providerID, metric, len(values), quantile(50), quantile(95), quantile(99), values[len(values)-1], over)
		return over
	}
	t.Logf("origin=PATCH_success_after_readback observation=HTTP_body_received poll_gap=%s", poll)
	report("fanout", "last_allow_after_ack", lastAnyAllow)
	report("fanout", "all_first_denies_after_ack", allDenied)
	for _, p := range providers {
		ledger(p, 0)
		if len(p.firstDeny) != p.affected {
			t.Fatalf("%s measured %d/%d", p.id, len(p.firstDeny), p.affected)
		}
		p.lastAllow = slices.DeleteFunc(p.lastAllow, func(d time.Duration) bool { return d == 0 })
		t.Logf("%s initial_logical=%d post_ack_allows=%d no_allow_observed=%d http_503=%d transport_errors=%d outside_window_errors=%d", p.id, p.logical, p.allows, p.affected-len(p.lastAllow), p.unavailable, p.transportErrors, p.outsideErrors)
		report(p.id, "last_allow_after_ack", p.lastAllow)
		report(p.id, "first_deny_after_ack", p.firstDeny)
		over := report(p.id, "first_deny_from_patch_start", p.fromStart)
		if os.Getenv("GRANT_TERMINATION_STRICT_1S") == "1" && over > 0 {
			t.Errorf("%s: %d of %d explicit denies exceeded %s from PATCH start", p.id, over, p.affected, target)
		}
	}
}
