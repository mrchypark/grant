package grant

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

type authTraceKey struct{}
type authTrace struct {
	id, span, parent, flags string
	started                 time.Time
	mu                      sync.Mutex
	stats                   map[string]int64
}

func traceIDBytes(n int) string {
	b := make([]byte, n)
	for {
		rand.Read(b)
		for _, v := range b {
			if v != 0 {
				return hex.EncodeToString(b)
			}
		}
	}
}

func validTraceID(s string) bool {
	nonzero := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

// StartAuthTrace preserves an explicitly installed request trace. Only accept
// canonical version 00 with the sampled bit or no flags.
func StartAuthTrace(ctx context.Context, traceparent string) context.Context {
	if ctx.Value(authTraceKey{}) != nil {
		return ctx
	}
	t := &authTrace{started: time.Now(), span: traceIDBytes(8), stats: make(map[string]int64, 22)}
	p := traceparent
	if len(p) == 55 && strings.HasPrefix(p, "00-") && p[35] == '-' && p[52] == '-' && validTraceID(p[3:35]) && validTraceID(p[36:52]) && (p[53:] == "00" || p[53:] == "01") {
		t.id, t.parent, t.flags = p[3:35], p[36:52], p[53:]
	} else {
		t.id, t.flags = traceIDBytes(16), "01"
	}
	for _, name := range []string{"db_read", "db_write", "db_commit", "introspection", "userinfo", "jwks", "jwt", "identity", "membership", "policy"} {
		t.stats[name] = 0
		t.stats[name+"_us"] = 0
	}
	return context.WithValue(ctx, authTraceKey{}, t)
}

func AuthTraceStats(ctx context.Context) map[string]int64 {
	t, _ := ctx.Value(authTraceKey{}).(*authTrace)
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]int64, len(t.stats))
	for k, v := range t.stats {
		out[k] = v
	}
	return out
}

func TracePhase(ctx context.Context, name string) func() {
	t, _ := ctx.Value(authTraceKey{}).(*authTrace)
	if t == nil {
		return func() {}
	}
	t.mu.Lock()
	_, ok := t.stats[name]
	t.mu.Unlock()
	if !ok || strings.HasSuffix(name, "_us") {
		return func() {}
	}
	start := time.Now()
	return sync.OnceFunc(func() {
		elapsed := time.Since(start).Microseconds()
		t.mu.Lock()
		t.stats[name]++
		t.stats[name+"_us"] += elapsed
		t.mu.Unlock()
	})
}

func TraceOutbound(ctx context.Context, req *http.Request) {
	t, _ := ctx.Value(authTraceKey{}).(*authTrace)
	if t == nil || req == nil {
		return
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set("Traceparent", "00-"+t.id+"-"+t.span+"-"+t.flags)
}

// LogAuthTrace deliberately excludes request metadata, SQL and errors.
func LogAuthTrace(ctx context.Context) {
	if t, _ := ctx.Value(authTraceKey{}).(*authTrace); t != nil {
		log.Printf("grant_auth_trace trace_id=%s span_id=%s parent_span_id=%s total_us=%d stats=%v", t.id, t.span, t.parent, time.Since(t.started).Microseconds(), AuthTraceStats(ctx))
	}
}
