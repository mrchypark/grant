package main

import (
	"encoding/json"
	"maps"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mrchypark/grant/internal/grant"
)

func TestBatchMetricsAppAuth(t *testing.T) {
	learner, err := grant.OpenPartitionLearner(grant.PartitionLearnerConfig{
		Endpoint: "http://127.0.0.1:0/partition", ProviderID: "docs", Token: "test-only-partition-token-0123456789",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer learner.Close()
	// A freshness check before any sync records a real learner-local event.
	if learner.IsFresh(time.Second) {
		t.Fatal("unsynced learner is fresh")
	}
	want := learner.PublicationMetrics()
	if want["not_ready"] == 0 {
		t.Fatal("missing pre-sync event")
	}
	for _, tc := range []struct {
		configured, sent string
		want             int
	}{
		{"", "", 503}, {"test-key", "", 401}, {"test-key", "wrong", 401}, {"test-key", "test-key", 200},
	} {
		mux := newPartitionLearnerMux("docs", learner, 0, tc.configured, "pep")
		req := httptest.NewRequest("GET", "/partition/metrics/batch-check-provider-user", nil)
		req.Header.Set("X-Grant-App-Auth-Key", tc.sent)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected status %d or caching", w.Code)
		}
		if w.Code == 200 {
			var result struct {
				Epoch             string            `json:"epoch"`
				Outcomes          map[string]uint64 `json:"outcomes"`
				UnavailableCauses map[string]uint64 `json:"unavailableCauses"`
				ProviderID        json.RawMessage   `json:"providerId"`
				Publication       map[string]uint64 `json:"publication"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Epoch == "" || result.Outcomes == nil || result.UnavailableCauses == nil || result.ProviderID != nil {
				t.Fatal("unexpected metrics shape")
			}
			if result.Publication == nil || !maps.Equal(result.Publication, want) {
				t.Fatalf("unexpected learner publication counters: %v", result.Publication)
			}
		} else if json.Valid(w.Body.Bytes()) {
			t.Fatal("unauthorized metrics response exposed JSON")
		}
	}
}
