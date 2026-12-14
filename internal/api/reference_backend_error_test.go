package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/client"
)

// Real official SDK HTTP errors -> actual shared API writer. No SQL codec or
// server is copied: the isolated backend always returns503 to reproduce loss.
func TestReferenceBackendUnavailableAndUnknownAre503WithoutReplay(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(503) }))
	defer server.Close()
	token := strings.Repeat("s", 40)
	c, err := client.NewManagedBearer([]string{server.URL}, token, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, tc := range []struct {
		name     string
		call     func() error
		sentinel error
	}{
		{"query", func() error {
			_, e := c.Query(context.Background(), rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
			return e
		}, client.ErrReadUnavailable},
		{"batch", func() error {
			_, e := c.QueryBatch(context.Background(), []rhiza.QueryRequest{{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable}})
			return e
		}, client.ErrReadUnavailable},
		{"execute", func() error {
			_, e := c.Execute(context.Background(), rhiza.ExecuteRequest{RequestID: "exact-original", SQL: "CREATE TABLE example(id INTEGER)"})
			return e
		}, client.ErrOutcomeUnknown},
		{"migrate", func() error { return c.Migrate(context.Background(), []rhiza.Migration{}) }, client.ErrOutcomeUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := calls.Load()
			err := tc.call()
			if !errors.Is(err, tc.sentinel) || calls.Load() != before+1 {
				t.Fatal("typed SDK failure changed or operation replayed")
			}
			w := httptest.NewRecorder()
			writeError(w, err)
			if w.Code != 503 {
				t.Fatalf("backend error returned%d, want503", w.Code)
			}
			if strings.Contains(w.Body.String(), token) {
				t.Fatal("backend credential leaked")
			}
		})
	}
}
