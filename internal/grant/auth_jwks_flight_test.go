package grant

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestJWKSFlightIsolationAndCancellation(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	j := newTestJWKS(t, "one")
	token := "Bearer " + j.sign(t, "one", "login", time.Now().Add(time.Hour))
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
			j.server.Config.Handler.ServeHTTP(w, r)
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer unblock()
	cfg := JWTConfig{JWKSURL: srv.URL, Issuer: j.issuer, Audience: j.aud}
	v := NewJWKSVerifier(cfg, srv.Client())
	verify := func(c context.Context, token string) <-chan error {
		ch := make(chan error, 1)
		go func() { _, err := v.Verify(c, token); ch <- err }()
		return ch
	}
	result := func(ch <-chan error) error {
		t.Helper()
		select {
		case err := <-ch:
			return err
		case <-ctx.Done():
			t.Fatal("blocked verification")
			return nil
		}
	}
	first, cancelFirst := context.WithCancel(ctx)
	defer cancelFirst()
	leader := verify(first, token)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	other := cfg
	other.Issuer = "https://other.example.test"
	if _, err := verifyJWTWithCache(ctx, other, v.client, &v.cache, token); err == nil || ErrorStatus(err) != 503 {
		t.Fatalf("cross-issuer flight: %v", err)
	}
	second, cancelSecond := context.WithCancel(ctx)
	defer cancelSecond()
	waiter := verify(second, token)
	remaining := verify(ctx, token)
	bad := verify(ctx, "Bearer "+j.sign(t, "expired", "login", time.Now().Add(-time.Hour)))
	for {
		v.cache.mu.RLock()
		joined := v.cache.flight != nil && v.cache.flight.waiters == 4
		v.cache.mu.RUnlock()
		if joined {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("callers did not join")
		case <-time.After(time.Millisecond):
		}
	}
	cancelSecond()
	cancelFirst()
	for _, ch := range []<-chan error{leader, waiter} {
		if err := result(ch); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled: %v", err)
		}
	}
	unblock()
	if err := result(remaining); err != nil {
		t.Fatal(err)
	}
	if err := result(bad); err == nil || ErrorStatus(err) != 401 {
		t.Fatalf("expired JWT: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("requests=%d", calls.Load())
	}
	if _, err := NewJWKSVerifier(cfg, srv.Client()).Verify(ctx, token); err != nil || calls.Load() != 2 {
		t.Fatalf("fresh verifier requests=%d err=%v", calls.Load(), err)
	}
}

func TestJWKSFlightLastCancelAndBackoff(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	started, aborted := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) != 1 {
			w.WriteHeader(503)
			return
		}
		close(started)
		select {
		case <-r.Context().Done():
			close(aborted)
		case <-ctx.Done():
		}
	}))
	defer srv.Close()
	cfg := JWTConfig{JWKSURL: srv.URL}
	var cache jwksCache
	c, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, _, _, err := resolveJWKSKey(c, cfg, srv.Client(), &cache, "key"); done <- err }()
	select {
	case <-started:
		cancel()
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-aborted:
	case <-ctx.Done():
		t.Fatal("orphaned refresh")
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, _, _, err := resolveJWKSKey(ctx, cfg, srv.Client(), &cache, "key"); err == nil || ErrorStatus(err) != 503 || calls.Load() != 1 {
		t.Fatalf("backoff: %v requests=%d", err, calls.Load())
	}
}

func TestJWKSFlightFailureStaleBounds(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	cfg := JWTConfig{JWKSURL: srv.URL, JWKSCacheTTLSeconds: 60}
	cache := &jwksCache{keys: map[string]jwksEntry{"old": {alg: "EdDSA"}}, fetchedAt: time.Now().Add(-2 * time.Minute)}
	for i := range 2 {
		key, _, expires, err := resolveJWKSKey(t.Context(), cfg, srv.Client(), cache, "old")
		if err != nil || key.alg != "EdDSA" || !expires.IsZero() {
			t.Fatalf("stale attempt %d: %v", i, err)
		}
	}
	cache.mu.Lock()
	cache.fetchedAt = time.Now().Add(-16 * time.Minute)
	cache.mu.Unlock()
	if _, _, _, err := resolveJWKSKey(t.Context(), cfg, srv.Client(), cache, "old"); err == nil || ErrorStatus(err) != 503 || calls.Load() != 1 {
		t.Fatalf("expired stale key: %v requests=%d", err, calls.Load())
	}
}
