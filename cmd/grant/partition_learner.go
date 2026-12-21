package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrchypark/grant/internal/grant"
)

func secureKeyEqual(got, want string) bool {
	if want == "" {
		return false
	}
	g := sha256.Sum256([]byte(got))
	w := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(g[:], w[:]) == 1
}

func validPartitionConsistency(c string) bool {
	return c == "" || c == "local" || c == "linearizable"
}

func newPartitionLearnerMux(providerID string, learner *grant.PartitionLearner, maxStaleness time.Duration, appAuthKey, pepClientID string) http.Handler {
	requireAppAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if appAuthKey == "" {
			http.Error(w, "app auth key not configured", http.StatusServiceUnavailable)
			return false
		}
		if !secureKeyEqual(r.Header.Get("X-Grant-App-Auth-Key"), appAuthKey) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		st := learner.Status()
		if !st.Ready || st.AppliedSlot == 0 || !learner.IsFresh(maxStaleness) {
			http.Error(w, "partition projection not ready", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	})
	mux.HandleFunc("GET /partition/status", func(w http.ResponseWriter, r *http.Request) {
		if !requireAppAuth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"providerId": providerID,
			"status":     learner.Status(),
		})
	})
	mux.HandleFunc("POST /partition/sync", func(w http.ResponseWriter, r *http.Request) {
		if !requireAppAuth(w, r) {
			return
		}
		if err := learner.Sync(r.Context()); err != nil {
			slog.Warn("manual partition sync failed", "provider", providerID, "error", err)
			http.Error(w, "partition sync unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"providerId": providerID,
			"status":     learner.Status(),
		})
	})
	mux.HandleFunc("POST /partition/check", func(w http.ResponseWriter, r *http.Request) {
		if !requireAppAuth(w, r) {
			return
		}
		if !learner.IsFresh(maxStaleness) {
			http.Error(w, "partition projection is stale", http.StatusServiceUnavailable)
			return
		}
		var req grant.ProjectionCheckRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if req.OrganizationID == "" || req.SubjectID == "" || req.ActionID == "" || req.ResourceType == "" || req.ResourceID == "" {
			http.Error(w, "missing required check fields", http.StatusBadRequest)
			return
		}
		if !validPartitionConsistency(req.Consistency) {
			http.Error(w, "invalid consistency", http.StatusBadRequest)
			return
		}
		if req.SubjectType == "" {
			req.SubjectType = "user"
		}
		allowed, slot, err := learner.CheckProjectionPermission(r.Context(), req)
		if err != nil {
			slog.Warn("partition check failed", "provider", providerID, "error", err)
			http.Error(w, "partition check unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"providerId": providerID,
			"allowed":    allowed,
			"slot":       slot,
		})
	})
	// Read-only Exposure-compatible HTTP capability catalog route delegating to
	// the same BuildActiveHTTPCatalog helper as gRPC PartitionPDP.
	mux.HandleFunc("GET /api/v2/http-capabilities/catalog/{providerId}", func(w http.ResponseWriter, r *http.Request) {
		if !requireAppAuth(w, r) {
			return
		}
		if r.PathValue("providerId") != providerID {
			http.Error(w, "forbidden: provider partition mismatch", http.StatusForbidden)
			return
		}
		if !learner.IsFresh(maxStaleness) {
			http.Error(w, "partition projection is stale", http.StatusServiceUnavailable)
			return
		}
		envelope, err := learner.BuildActiveHTTPCatalog(r.Context(), pepClientID)
		if err != nil {
			status := grant.ErrorStatus(err)
			if status == 0 {
				status = http.StatusServiceUnavailable
			}
			http.Error(w, err.Error(), status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"`+envelope.CatalogDigest+`"`)
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(envelope)
	})
	return mux
}

func parseDurationEnv(name string, fallback time.Duration, allowZero bool) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 || (!allowZero && d == 0) {
		return 0, fmt.Errorf("invalid %s", name)
	}
	return d, nil
}

func runPartitionLearner(ctx context.Context) error {
	bindAddr := os.Getenv("GRANT_BIND_ADDR")
	if bindAddr == "" {
		bindAddr = "0.0.0.0:8080"
	}
	providerID := strings.TrimSpace(os.Getenv("GRANT_PARTITION_PROVIDER"))
	if providerID == "grant-management" {
		return fmt.Errorf("partition learner does not support grant-management platform provider")
	}
	endpoint := os.Getenv("GRANT_PARTITION_ENDPOINT")
	token := os.Getenv("GRANT_PARTITION_TOKEN")
	appAuthKey := os.Getenv("GRANT_APP_AUTH_KEY")
	pepClientID := strings.TrimSpace(os.Getenv("GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID"))
	maxStaleness, err := parseDurationEnv("GRANT_PARTITION_MAX_STALENESS", 30*time.Second, false)
	if err != nil {
		return err
	}
	refresh, err := parseDurationEnv("GRANT_PARTITION_REFRESH_INTERVAL", 2*time.Second, false)
	if err != nil {
		return err
	}
	if refresh >= maxStaleness {
		return fmt.Errorf("GRANT_PARTITION_REFRESH_INTERVAL (%s) must be less than GRANT_PARTITION_MAX_STALENESS (%s)", refresh, maxStaleness)
	}
	longPollWait, err := parseDurationEnv("GRANT_PARTITION_LONG_POLL_WAIT", 5*time.Second, true)
	if err != nil {
		return err
	}
	if longPollWait > 0 && longPollWait >= maxStaleness {
		longPollWait = maxStaleness / 2
	}
	learner, err := grant.OpenPartitionLearner(grant.PartitionLearnerConfig{
		Endpoint:        endpoint,
		Token:           token,
		ProviderID:      providerID,
		RefreshInterval: refresh,
		LongPollWait:    longPollWait,
	})
	if err != nil {
		return err
	}
	defer func() { _ = learner.Close() }()

	if err := learner.Sync(ctx); err != nil {
		slog.Warn("initial partition learner sync failed; background refresh will retry", "provider", providerID, "error", err)
	}
	var refreshWG sync.WaitGroup
	refreshCtx, stopRefresh := context.WithCancel(ctx)
	refreshWG.Add(1)
	go func() {
		defer refreshWG.Done()
		if err := learner.RunRefresh(refreshCtx, refresh); err != nil && refreshCtx.Err() == nil {
			slog.Warn("partition learner refresh loop stopped", "provider", providerID, "error", err)
		}
	}()
	defer func() {
		stopRefresh()
		refreshWG.Wait()
	}()

	server := &http.Server{
		Addr:              bindAddr,
		Handler:           newPartitionLearnerMux(providerID, learner, maxStaleness, appAuthKey, pepClientID),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 2)
	stopGRPC := func() {}
	if pdpAddr := strings.TrimSpace(os.Getenv(pdpGRPCListenEnv)); pdpAddr != "" {
		if appAuthKey == "" {
			return fmt.Errorf("partition learner gRPC PDP requires GRANT_APP_AUTH_KEY")
		}
		if pepClientID == "" {
			return fmt.Errorf("partition learner gRPC PDP requires GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID")
		}
		var jwksTTL uint64
		if raw := strings.TrimSpace(os.Getenv("GRANT_JWT_JWKS_CACHE_TTL_SECONDS")); raw != "" {
			parsed, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid GRANT_JWT_JWKS_CACHE_TTL_SECONDS")
			}
			jwksTTL = parsed
		}
		jwtCfg := grant.JWTConfig{
			JWKSURL:             strings.TrimSpace(os.Getenv("GRANT_JWT_JWKS_URL")),
			Issuer:              strings.TrimSpace(os.Getenv("GRANT_JWT_ISSUER")),
			Audience:            strings.TrimSpace(os.Getenv("GRANT_JWT_AUDIENCE")),
			ClientID:            strings.TrimSpace(os.Getenv("GRANT_JWT_CLIENT_ID")),
			JWKSCacheTTLSeconds: jwksTTL,
		}
		if err := grant.ValidateJWTConfig(jwtCfg); err != nil {
			return fmt.Errorf("partition learner gRPC PDP: %w", err)
		}
		pdpCfg, err := pdpGRPCFromEnv(grant.DatabaseConfig{RuntimeMode: "partition-learner"})
		if err != nil {
			return err
		}
		pdpListener, err := pdpCfg.listen()
		if err != nil {
			return err
		}
		defer func() { _ = pdpListener.Close() }()
		verifier := grant.NewJWKSVerifier(jwtCfg, nil)
		partitionPDP, err := grant.NewPartitionPDP(learner, verifier, grant.PartitionPDPConfig{
			PEPClientID:  pepClientID,
			MaxStaleness: maxStaleness,
		})
		if err != nil {
			return err
		}
		stopGRPC = pdpCfg.startWithService(pdpListener, partitionPDP, appAuthKey, errCh)
		defer stopGRPC()
	}
	go func() { errCh <- server.ListenAndServe() }()
	select {
	case err := <-errCh:
		stopGRPC()
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		stopGRPC()
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
	return nil
}

func mountVoterPartitionRoutes(base http.Handler, store *grant.Store, masterKey string) http.Handler {
	providerID := os.Getenv("GRANT_PARTITION_PROVIDER")
	token := os.Getenv("GRANT_PARTITION_TOKEN")
	if providerID == "" && token == "" {
		return base
	}
	if providerID == "" || token == "" {
		slog.Warn("partition routes disabled: both GRANT_PARTITION_PROVIDER and GRANT_PARTITION_TOKEN are required")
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
			if masterKey == "" {
				http.Error(w, "master key not configured", http.StatusServiceUnavailable)
				return
			}
			if !secureKeyEqual(r.Header.Get("X-Grant-Master-Key"), masterKey) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			count, err := store.RefreshProviderAuthzProjection(r.Context(), providerID)
			if err != nil {
				slog.Warn("partition projection refresh failed", "provider", providerID, "error", err)
				http.Error(w, "projection refresh failed", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(map[string]any{"providerId": providerID, "rows": count})
			return
		}
		base.ServeHTTP(w, r)
	})
}
