package grant

import (
	"slices"
	"sync"
	"testing"
	"time"
)

func TestEnsureRegistrationDB(t *testing.T) {
	ctx, s := serviceFixture(t)
	j := newTestJWKS(t, "https://grant.example.test/")
	s.cfg.Auth = AuthConfig{JWT: JWTConfig{JWKSURL: j.server.URL, Issuer: j.issuer, Audience: j.aud}}
	s.client = j.server.Client()
	lifecycleExec(t, ctx, s, "INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('registration','Registration',1,'now','now')")
	var firstID string
	var initialWrites int64
	for _, tc := range []struct {
		name     string
		parallel bool
		sub      string
	}{
		{"first", false, "one"}, {"repeat", false, "one"}, {"warm12", true, "one"}, {"cold12", true, "two"},
	} {
		token := "Bearer " + j.sign(t, tc.sub, "login", time.Now().Add(time.Hour))
		c := StartAuthTrace(ctx, "")
		n := 1
		if tc.parallel {
			n = 12
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		ids := make([]string, n)
		for i := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				u, err := s.EnsureCurrentUser(c, token)
				if err != nil {
					t.Error(err)
					return
				}
				ids[i] = u.UserID
			}()
		}
		close(start)
		wg.Wait()
		for _, id := range ids {
			if id == "" || id != ids[0] {
				t.Fatal("unstable registration", tc.name)
			}
		}
		a := AuthTraceStats(c)
		t.Logf("%s reads=%d writes=%d commits=%d", tc.name, a["db_read"], a["db_write"], a["db_commit"])
		switch tc.name {
		case "first":
			firstID, initialWrites = ids[0], a["db_write"]
			if initialWrites < 2 || a["db_commit"] != initialWrites {
				t.Fatal("missing registration or projection commit")
			}
		case "cold12":
			if ids[0] == firstID || a["db_write"] != initialWrites || a["db_commit"] != initialWrites {
				t.Fatal("expected one registration and refresh")
			}
		default:
			if ids[0] != firstID || a["db_read"] != int64(2*n) || a["db_write"] != 0 || a["db_commit"] != 0 {
				t.Fatalf("%s: expected two reads per caller and no mutations", tc.name)
			}
		}
	}
	claims := map[string]any{"iss": j.issuer, "aud": j.aud, "sub": "one", "azp": "login", "exp": time.Now().Add(time.Hour).Unix(), "name": "Updated", "email": "updated@example.test", "email_verified": true}
	profile := "Bearer " + signTestJWT(t, "EdDSA", j.kid, j.priv, claims)
	missing := "Bearer " + j.sign(t, "one", "login", time.Now().Add(time.Hour))
	for i, token := range []string{profile, profile, missing} {
		c := StartAuthTrace(ctx, "")
		u, err := s.EnsureCurrentUser(c, token)
		if err != nil || u.UserID != firstID {
			t.Fatalf("profile %d: %v", i, err)
		}
		var want int64
		if i == 0 {
			want = initialWrites
		}
		a := AuthTraceStats(c)
		if a["db_write"] != want || a["db_commit"] != want {
			t.Fatalf("profile %d writes=%d commits=%d want=%d", i, a["db_write"], a["db_commit"], want)
		}
	}
	lifecycleExec(t, ctx, s, "UPDATE users SET active=0 WHERE id=?", firstID)
	c := StartAuthTrace(ctx, "")
	claims["name"] = "Rejected"
	if _, err := s.EnsureCurrentUser(c, "Bearer "+signTestJWT(t, "EdDSA", j.kid, j.priv, claims)); ErrorStatus(err) != 403 || AuthTraceStats(c)["db_write"] != 0 {
		t.Fatalf("inactive identity: %v", err)
	}
	u, err := s.store.GetUserWithConsistency(ctx, firstID, ReadStrong)
	if err != nil || u.Active || u.DisplayName != "Updated" || ptrValue(u.Email) != "updated@example.test" {
		t.Fatal("profile was lost or inactive user changed", err)
	}
}

func TestEnsureRegistrationRefreshRetry(t *testing.T) {
	ctx, s := serviceFixture(t)
	j := newTestJWKS(t, "https://grant.example.test/")
	s.cfg.Auth = AuthConfig{JWT: JWTConfig{JWKSURL: j.server.URL, Issuer: j.issuer, Audience: j.aud}}
	s.client = j.server.Client()
	token := "Bearer " + j.sign(t, "retry", "login", time.Now().Add(time.Hour))
	lifecycleExec(t, ctx, s, "INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('retry','Retry',1,'now','now')")
	// Break only the projection in this disposable DB, not the identity commit.
	lifecycleExec(t, ctx, s, "ALTER TABLE provider_authz_projection RENAME TO unavailable_projection")
	first, err := s.EnsureCurrentUser(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	c := StartAuthTrace(ctx, "")
	again, err := s.EnsureCurrentUser(c, token)
	if err != nil || again.UserID != first.UserID || AuthTraceStats(c)["db_write"] != 0 {
		t.Fatal("repeat should not resubmit registration or refresh", err)
	}
	lifecycleExec(t, ctx, s, "ALTER TABLE unavailable_projection RENAME TO provider_authz_projection")
	// No further Ensure: the original failed notification must still reconcile.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		rows, err := s.store.Query(ctx, ReadStrong, "SELECT 1 FROM provider_authz_projection WHERE partition_id='retry' AND entry_key='provider:retry'")
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 1 {
			return
		}
	}
	t.Fatal("pending projection was not repaired")
}

func TestEnsureRepeatedTiming(t *testing.T) {
	ctx, s := serviceFixture(t)
	j := newTestJWKS(t, "https://grant.example.test/")
	s.cfg.Auth = AuthConfig{JWT: JWTConfig{JWKSURL: j.server.URL, Issuer: j.issuer, Audience: j.aud}}
	s.client = j.server.Client()
	lifecycleExec(t, ctx, s, "INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('registration','Registration',1,'now','now')")
	token := "Bearer " + j.sign(t, "one", "login", time.Now().Add(time.Hour))
	warm, err := s.EnsureCurrentUser(ctx, token)
	if err != nil {
		t.Fatal(err)
	}

	var elapsed [20]time.Duration
	var reads, writes, commits int64
	for i := range elapsed {
		c := StartAuthTrace(ctx, "")
		start := time.Now()
		u, err := s.EnsureCurrentUser(c, token)
		elapsed[i] = time.Since(start)
		if err != nil || u.UserID != warm.UserID {
			t.Fatalf("repeat %d: identity mismatch or error: %v", i+1, err)
		}
		stats := AuthTraceStats(c)
		reads += stats["db_read"]
		writes += stats["db_write"]
		commits += stats["db_commit"]
	}
	slices.Sort(elapsed[:])
	// Nearest ranks for 20 samples: 10th and 19th. DB totals exclude warmup.
	t.Logf("n=%d p50=%s p95=%s db_read=%d db_write=%d db_commit=%d",
		len(elapsed), elapsed[9], elapsed[18], reads, writes, commits)
}
