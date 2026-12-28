package api

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/grant/internal/grant"
)

func TestAuthTraceMiddleware(t *testing.T) {
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)
	s := &Server{mux: http.NewServeMux()}
	var outbound string
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		grant.TracePhase(r.Context(), "policy")()
		grant.TracePhase(r.Context(), "never-log")()
		req := &http.Request{}
		grant.TraceOutbound(r.Context(), req)
		outbound = req.Header.Get("Traceparent")
	})
	const p = "00-abcdef0123456789abcdef0123456789-0123456789abcdef-01"
	r := httptest.NewRequest("GET", "/never-log?q=never-log", nil)
	r.Header.Set("Authorization", "Bearer never-log")
	r.Header.Set("Traceparent", p)
	t.Setenv("GRANT_AUTH_TRACE", "true")
	s.ServeHTTP(httptest.NewRecorder(), r)
	if outbound != "" || buf.Len() != 0 {
		t.Fatal("trace enabled without opt-in")
	}
	t.Setenv("GRANT_AUTH_TRACE", "1")
	s.ServeHTTP(httptest.NewRecorder(), r)
	if len(outbound) != 55 || !strings.HasPrefix(outbound, p[:36]) || !strings.Contains(buf.String(), "span_id="+outbound[36:52]+" parent_span_id="+p[36:52]) || !strings.Contains(buf.String(), "policy:1") || strings.Contains(buf.String(), "never-log") {
		t.Fatal("unsafe or incomplete log")
	}
	buf.Reset()
	r.Header.Add("Traceparent", "never-log")
	s.ServeHTTP(httptest.NewRecorder(), r)
	if strings.Contains(buf.String(), p[3:35]) || strings.Contains(buf.String(), "never-log") {
		t.Fatal("duplicate headers accepted")
	}
	ctx := grant.StartAuthTrace(r.Context(), p)
	s.ServeHTTP(httptest.NewRecorder(), r.WithContext(ctx))
	if grant.AuthTraceStats(ctx)["policy"] != 1 {
		t.Fatal("explicit trace replaced")
	}
}
