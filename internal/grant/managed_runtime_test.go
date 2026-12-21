package grant

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestManagedModeRequested(t *testing.T) {
	t.Setenv("RHIZA_APP_MODE", "")
	if ManagedModeRequested() {
		t.Fatal("expected managed mode to be disabled by default")
	}
	t.Setenv("RHIZA_APP_MODE", "direct")
	if ManagedModeRequested() {
		t.Fatal("expected managed mode to be disabled for direct mode")
	}
	t.Setenv("RHIZA_APP_MODE", "managed")
	if !ManagedModeRequested() {
		t.Fatal("expected managed mode to be enabled when RHIZA_APP_MODE=managed")
	}
}

func TestWrapRecoveryProbePassThroughWithoutManagedApp(t *testing.T) {
	base := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	var nilStore *Store
	rec := httptest.NewRecorder()
	nilStore.WrapRecoveryProbe(base).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 from nil store passthrough, got %d", rec.Code)
	}
	directStore := &Store{}
	if directStore.IsManaged() || directStore.hasLocalDB() {
		t.Fatal("expected empty store to report unmanaged and no local DB")
	}
	rec = httptest.NewRecorder()
	directStore.WrapRecoveryProbe(base).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 from direct store passthrough, got %d", rec.Code)
	}
}
