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

func runPartitionLearner(ctx context.Context) error {
	bindAddr := os.Getenv("GRANT_BIND_ADDR")
	if bindAddr == "" {
		bindAddr = "0.0.0.0:8080"
	}
	providerID := os.Getenv("GRANT_PARTITION_PROVIDER")
	endpoint := os.Getenv("GRANT_PARTITION_ENDPOINT")
	token := os.Getenv("GRANT_PARTITION_TOKEN")
	appAuthKey := os.Getenv("GRANT_APP_AUTH_KEY")
	maxStaleness := 30 * time.Second
	if raw := os.Getenv("GRANT_PARTITION_MAX_STALENESS"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid GRANT_PARTITION_MAX_STALENESS")
		}
		maxStaleness = d
	}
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
	// Read-only Exposure-compatible HTTP capability catalog route.
	// Full PEP decision evaluation (/api/v2/http-capabilities/decide) stays on
	// the voter PDP because it enforces JWT verification, application/consent,
	// agreements, group bindings, and PEP policy checks.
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
		cat, _, err := learner.GetActiveHTTPCapabilityCatalog(r.Context(), "local")
		if err != nil {
			slog.Warn("partition catalog read failed", "provider", providerID, "error", err)
			http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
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

	server := &http.Server{
		Addr:              bindAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 2)
	stopGRPC := func() {}
	if pdpAddr := strings.TrimSpace(os.Getenv(pdpGRPCListenEnv)); pdpAddr != "" {
		jwksURL := strings.TrimSpace(os.Getenv("GRANT_JWT_JWKS_URL"))
		issuer := strings.TrimSpace(os.Getenv("GRANT_JWT_ISSUER"))
		audience := strings.TrimSpace(os.Getenv("GRANT_JWT_AUDIENCE"))
		pepClientID := strings.TrimSpace(os.Getenv("GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID"))
		if jwksURL == "" || issuer == "" || audience == "" {
			return fmt.Errorf("partition learner gRPC PDP requires GRANT_JWT_JWKS_URL, GRANT_JWT_ISSUER, and GRANT_JWT_AUDIENCE")
		}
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
		pdpCfg, err := pdpGRPCFromEnv(grant.DatabaseConfig{RuntimeMode: "partition-learner"})
		if err != nil {
			return err
		}
		pdpListener, err := pdpCfg.listen()
		if err != nil {
			return err
		}
		defer func() { _ = pdpListener.Close() }()
		verifier := grant.NewJWKSVerifier(grant.JWTConfig{
			JWKSURL:             jwksURL,
			Issuer:              issuer,
			Audience:            audience,
			ClientID:            strings.TrimSpace(os.Getenv("GRANT_JWT_CLIENT_ID")),
			JWKSCacheTTLSeconds: jwksTTL,
		}, nil)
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
	if !store.IsManaged() {
		slog.Warn("partition routes disabled: managed Rhiza runtime is required", "provider", providerID)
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
