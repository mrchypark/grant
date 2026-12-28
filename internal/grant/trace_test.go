package grant

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

const testTraceParent = "00-abcdef0123456789abcdef0123456789-0123456789abcdef-00"

func TestAuthTraceParent(t *testing.T) {
	p := testTraceParent
	for _, v := range []string{"", p + " ", p + ", " + p, strings.ToUpper(p), "ff" + p[2:], p[:53] + "zz", p[:53] + "ff", p[:3] + strings.Repeat("0", 32) + p[35:], p[:36] + strings.Repeat("0", 16) + p[52:], p[:35] + "_" + p[36:]} {
		tr := StartAuthTrace(t.Context(), v).Value(authTraceKey{}).(*authTrace)
		if tr.parent != "" || tr.id == p[3:35] || !validTraceID(tr.id) {
			t.Error("invalid parent accepted")
		}
	}
	ctx := StartAuthTrace(t.Context(), p)
	tr := ctx.Value(authTraceKey{}).(*authTrace)
	req := &http.Request{}
	TraceOutbound(ctx, req)
	if tr.parent != p[36:52] || tr.span == tr.parent || !validTraceID(tr.span) || req.Header.Get("Traceparent") != p[:36]+tr.span+"-00" {
		t.Fatal("span linkage")
	}
}

func TestAuthTraceStats(t *testing.T) {
	ctx := StartAuthTrace(t.Context(), "")
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			done := TracePhase(ctx, "policy")
			time.Sleep(time.Millisecond)
			done()
			done()
			AuthTraceStats(ctx)
		})
	}
	wg.Wait()
	TracePhase(ctx, "policy_us")()
	TracePhase(ctx, "unknown")()
	TracePhase(ctx, "jwt")()
	TracePhase(ctx, "jwks")()
	m := AuthTraceStats(ctx)
	if len(m) != 20 || m["jwt"] != 1 || m["jwks"] != 1 || m["policy"] != 20 || m["policy_us"] <= 0 {
		t.Fatal(m)
	}
	m["policy"] = 0
	if AuthTraceStats(ctx)["policy"] != 20 {
		t.Fatal("mutable snapshot")
	}
}

func TestAuthTraceStore(t *testing.T) {
	s, err := OpenStore(t.Context(), Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := StartAuthTrace(t.Context(), testTraceParent)
	if _, err := s.Query(ctx, ReadStrong, "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(ctx, "CREATE TABLE trace_test (id INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExecuteReturningRow(ctx, Statement{SQL: "INSERT INTO trace_test (id) VALUES (1) RETURNING id"}, "SELECT id FROM trace_test"); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Store{}).Execute(ctx, "rejected"); err == nil {
		t.Fatal("expected rejection")
	}
	m := AuthTraceStats(ctx)
	if m["db_read"] != 1 || m["db_write"] != 3 || m["db_commit"] != 2 || m["db_commit_us"] > m["db_write_us"] {
		t.Fatal(m)
	}
}
