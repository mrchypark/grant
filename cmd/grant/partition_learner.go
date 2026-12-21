package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/mrchypark/grant/internal/grant"
)

func runPartitionLearner(ctx context.Context) error {
	bindAddr := os.Getenv("GRANT_BIND_ADDR")
	if bindAddr == "" {
		bindAddr = "0.0.0.0:8080"
	}
	providerID := os.Getenv("GRANT_PARTITION_PROVIDER")
	endpoint := os.Getenv("GRANT_PARTITION_ENDPOINT")
	token := os.Getenv("GRANT_PARTITION_TOKEN")
	appAuthKey := os.Getenv("GRANT_APP_AUTH_KEY")
	refresh := 2 * time.Second
	if raw := os.Getenv("GRANT_PARTITION_REFRESH_INTERVAL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid GRANT_PARTITION_REFRESH_INTERVAL")
		}
		refresh = d
	}
	learner, err := grant.OpenPartitionLearner(grant.PartitionLearnerConfig{
		Endpoint:        endpoint,
		Token:           token,
		ProviderID:      providerID,
		RefreshInterval: refresh,
	})
	if err != nil {
		return err
	}
	defer func() { _ = learner.Close() }()

	if err := learner.Sync(ctx); err != nil {
		slog.Warn("initial partition learner sync failed; background refresh will retry", "provider", providerID, "error", err)
	}
	go func() {
		if err := learner.RunRefresh(ctx, refresh); err != nil && ctx.Err() == nil {
			slog.Warn("partition learner refresh loop stopped", "provider", providerID, "error", err)
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		st := learner.Status()
		if st.AppliedSlot == 0 && st.LastRefresh.IsZero() {
			http.Error(w, "partition projection not yet synced", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "ready",
			"providerId":  providerID,
			"appliedSlot": st.AppliedSlot,
		})
	})
	mux.HandleFunc("GET /partition/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"providerId": providerID,
			"status":     learner.Status(),
		})
	})
	mux.HandleFunc("POST /partition/sync", func(w http.ResponseWriter, r *http.Request) {
		if err := learner.Sync(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"providerId": providerID,
			"status":     learner.Status(),
		})
	})
	mux.HandleFunc("POST /partition/check", func(w http.ResponseWriter, r *http.Request) {
		var req grant.ProjectionCheckRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		allowed, slot, err := learner.CheckProjectionPermission(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"providerId": providerID,
			"allowed":    allowed,
			"slot":       slot,
		})
	})
	// Exposure-compatible HTTP capability catalog and decision routes.
	requireAppAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if appAuthKey == "" {
			http.Error(w, "app auth key not configured", http.StatusServiceUnavailable)
			return false
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Grant-App-Auth-Key")), []byte(appAuthKey)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/v2/http-capabilities/catalog/{providerId}", func(w http.ResponseWriter, r *http.Request) {
		if !requireAppAuth(w, r) {
			return
		}
		if r.PathValue("providerId") != providerID {
			http.Error(w, "forbidden: provider partition mismatch", http.StatusForbidden)
			return
		}
		cat, _, err := learner.GetActiveHTTPCapabilityCatalog(r.Context(), "linearizable")
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if cat == nil {
			http.Error(w, "active HTTP capability catalog not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"`+cat.CatalogDigest+`"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(cat.CanonicalJSON))
	})
	mux.HandleFunc("POST /api/v2/http-capabilities/decide", func(w http.ResponseWriter, r *http.Request) {
		if !requireAppAuth(w, r) {
			return
		}
		var in struct {
			ProviderID     string `json:"providerId"`
			OrganizationID string `json:"organizationId"`
			SubjectType    string `json:"subjectType"`
			SubjectID      string `json:"subjectId"`
			ActionID       string `json:"actionId"`
			ResourceType   string `json:"resourceType"`
			ResourceID     string `json:"resourceId"`
			Consistency    string `json:"consistency"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if in.ProviderID != "" && in.ProviderID != providerID {
			http.Error(w, "forbidden: provider partition mismatch", http.StatusForbidden)
			return
		}
		subjectType := in.SubjectType
		if subjectType == "" {
			subjectType = "user"
		}
		allowed, slot, err := learner.CheckProjectionPermission(r.Context(), grant.ProjectionCheckRequest{
			OrganizationID: in.OrganizationID,
			SubjectType:    subjectType,
			SubjectID:      in.SubjectID,
			ActionID:       in.ActionID,
			ResourceType:   in.ResourceType,
			ResourceID:     in.ResourceID,
			Consistency:    in.Consistency,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		decision := "deny"
		reason := "no_matching_grant"
		if allowed {
			decision = "allow"
			reason = "granted"
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"allowed":    allowed,
			"decision":   decision,
			"reason":     reason,
			"providerId": providerID,
			"slot":       slot,
		})
	})

	server := &http.Server{
		Addr:              bindAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe() }()
	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
	return nil
}

func mountVoterPartitionRoutes(base http.Handler, store *grant.Store, masterKey string) http.Handler {
	providerID := os.Getenv("GRANT_PARTITION_PROVIDER")
	token := os.Getenv("GRANT_PARTITION_TOKEN")
	if providerID == "" || token == "" || !store.IsManaged() {
		return base
	}
	partHandler, err := store.PartitionHandler(providerID, token)
	if err != nil {
		slog.Warn("partition handler disabled", "provider", providerID, "error", err)
		return base
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/partition" {
			partHandler.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/ops/partition/refresh" && r.Method == http.MethodPost {
			key := r.Header.Get("X-Grant-Master-Key")
			if subtle.ConstantTimeCompare([]byte(key), []byte(masterKey)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			count, err := store.RefreshProviderAuthzProjection(r.Context(), providerID)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"providerId": providerID, "rows": count})
			return
		}
		base.ServeHTTP(w, r)
	})
}
