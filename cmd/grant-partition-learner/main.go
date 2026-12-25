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
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mrchypark/grant/internal/grant"
	"github.com/mrchypark/grant/internal/pdpserver"
	partition "github.com/mrchypark/rhiza/pkg/partitionclient"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("Grant partition learner stopped", "error", err)
		os.Exit(1)
	}
}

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
		_ = json.NewEncoder(w).Encode(map[string]any{"providerId": providerID, "status": learner.Status()})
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
		_ = json.NewEncoder(w).Encode(map[string]any{"providerId": providerID, "status": learner.Status()})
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
		_ = json.NewEncoder(w).Encode(map[string]any{"providerId": providerID, "allowed": allowed, "slot": slot})
	})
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
			if status >= 400 && status < 500 {
				http.Error(w, err.Error(), status)
				return
			}
			slog.Warn("partition catalog read failed", "provider", providerID, "error", err)
			http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"`+envelope.CatalogDigest+`"`)
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(envelope)
	})
	return mux
}

func preparePartitionDataDir(dataDir string) error {
	if dataDir == "" {
		return nil
	}
	// Assumes one partition learner per host/dedicated dataDir, so sweeping
	// leftover partition-view-*.db* files on startup cannot affect another learner.
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create GRANT_PARTITION_DATA_DIR: %w", err)
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "partition-view-") || !strings.Contains(name, ".db") {
			continue
		}
		path := filepath.Join(dataDir, name)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale partition view %s: %w", path, err)
		}
	}
	return nil
}

func run(ctx context.Context) error {
	bindAddr := os.Getenv("GRANT_BIND_ADDR")
	if bindAddr == "" {
		bindAddr = "0.0.0.0:8080"
	}
	guarded := strings.TrimSpace(os.Getenv("GRANT_PARTITION_GUARDED")) == "true"
	var (
		providerID string
		endpoint   string
		token      string
		binding    partition.Binding
		guardCfg   partition.GuardConfig
	)
	appAuthKey := os.Getenv("GRANT_APP_AUTH_KEY")
	if guarded {
		var bErr error
		binding, bErr = partition.BindingFromEnv(os.Getenv)
		if bErr != nil {
			return fmt.Errorf("load guarded partition binding: %w", bErr)
		}
		providerID = binding.Partition
		if providerID == "grant-management" {
			return fmt.Errorf("partition learner does not support grant-management platform provider")
		}
		k8s, ns, kErr := partition.NewInClusterServiceClient(strings.TrimSpace(os.Getenv("GRANT_PARTITION_GUARD_NAMESPACE")))
		if kErr != nil {
			return fmt.Errorf("create in-cluster Kubernetes service client for guarded partition learner: %w", kErr)
		}
		guardCfg = partition.GuardConfig{
			Kubernetes:            k8s,
			Namespace:             ns,
			Endpoint:              strings.TrimSpace(os.Getenv("GRANT_PARTITION_ENDPOINT")),
			Token:                 os.Getenv("GRANT_PARTITION_TOKEN"),
			ServiceUID:            strings.TrimSpace(os.Getenv("GRANT_PARTITION_GUARD_SERVICE_UID")),
			SourceUID:             strings.TrimSpace(os.Getenv("GRANT_PARTITION_GUARD_SOURCE_UID")),
			Durability:            strings.TrimSpace(os.Getenv("GRANT_PARTITION_GUARD_DURABILITY")),
			AllowAsyncLossConsent: binding.AllowAsyncLossConsent,
		}
	} else {
		providerID = strings.TrimSpace(os.Getenv("GRANT_PARTITION_PROVIDER"))
		if providerID == "" {
			return fmt.Errorf("GRANT_PARTITION_PROVIDER is required")
		}
		if providerID == "grant-management" {
			return fmt.Errorf("partition learner does not support grant-management platform provider")
		}
		endpoint = strings.TrimSpace(os.Getenv("GRANT_PARTITION_ENDPOINT"))
		eu, err := url.Parse(endpoint)
		if err != nil || eu.Host == "" || eu.User != nil || eu.RawQuery != "" || eu.Fragment != "" || (eu.Scheme != "http" && eu.Scheme != "https") {
			return fmt.Errorf("invalid GRANT_PARTITION_ENDPOINT")
		}
		allowInsecureHTTP := strings.TrimSpace(os.Getenv("GRANT_PARTITION_ALLOW_INSECURE_HTTP")) == "true"
		if eu.Scheme == "http" {
			host := eu.Hostname()
			if host != "127.0.0.1" && host != "localhost" && host != "::1" {
				if !allowInsecureHTTP {
					return fmt.Errorf("GRANT_PARTITION_ENDPOINT must use https for non-loopback hosts (set GRANT_PARTITION_ALLOW_INSECURE_HTTP=true to allow plain http)")
				}
				slog.Warn("using plain HTTP for non-loopback GRANT_PARTITION_ENDPOINT", "endpoint", endpoint)
			}
		}
		token = os.Getenv("GRANT_PARTITION_TOKEN")
		if len(token) < 32 {
			return fmt.Errorf("GRANT_PARTITION_TOKEN must be at least 32 bytes")
		}
		if appAuthKey != "" && secureKeyEqual(token, appAuthKey) {
			return fmt.Errorf("GRANT_PARTITION_TOKEN must differ from GRANT_APP_AUTH_KEY")
		}
	}
	pepClientID := strings.TrimSpace(os.Getenv("GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID"))
	maxStaleness, err := parseDurationEnv("GRANT_PARTITION_MAX_STALENESS", 45*time.Second, false)
	if err != nil {
		return err
	}
	refresh, err := parseDurationEnv("GRANT_PARTITION_REFRESH_INTERVAL", 2*time.Second, false)
	if err != nil {
		return err
	}
	longPollWait, err := parseDurationEnv("GRANT_PARTITION_LONG_POLL_WAIT", 15*time.Second, true)
	if err != nil {
		return err
	}
	if refresh >= maxStaleness {
		return fmt.Errorf("GRANT_PARTITION_REFRESH_INTERVAL (%s) must be less than GRANT_PARTITION_MAX_STALENESS (%s)", refresh, maxStaleness)
	}
	if longPollWait > 0 && refresh+longPollWait >= maxStaleness {
		return fmt.Errorf("GRANT_PARTITION_REFRESH_INTERVAL + GRANT_PARTITION_LONG_POLL_WAIT (%s) must be less than GRANT_PARTITION_MAX_STALENESS (%s)", refresh+longPollWait, maxStaleness)
	}
	pdpCfg, err := pdpserver.FromEnv("partition-learner")
	if err != nil {
		return err
	}
	var (
		jwtCfg      grant.JWTConfig
		pdpListener net.Listener
	)
	if pdpCfg.Addr != "" {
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
		jwtCfg = grant.JWTConfig{
			JWKSURL:             strings.TrimSpace(os.Getenv("GRANT_JWT_JWKS_URL")),
			Issuer:              strings.TrimSpace(os.Getenv("GRANT_JWT_ISSUER")),
			Audience:            strings.TrimSpace(os.Getenv("GRANT_JWT_AUDIENCE")),
			ClientID:            strings.TrimSpace(os.Getenv("GRANT_JWT_CLIENT_ID")),
			JWKSCacheTTLSeconds: jwksTTL,
		}
		if err := grant.ValidateJWTConfig(jwtCfg); err != nil {
			return fmt.Errorf("partition learner gRPC PDP: %w", err)
		}
	}
	// Pre-bind both HTTP and gRPC listeners before opening/syncing the learner
	// so config or port failures never hammer the voter on CrashLoopBackOff.
	httpListener, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return err
	}
	defer func() { _ = httpListener.Close() }()
	if pdpCfg.Addr != "" {
		pdpListener, err = pdpCfg.Listen()
		if err != nil {
			return err
		}
		defer func() { _ = pdpListener.Close() }()
	}
	dataDir := strings.TrimSpace(os.Getenv("GRANT_PARTITION_DATA_DIR"))
	if err := preparePartitionDataDir(dataDir); err != nil {
		return err
	}
	var learner *grant.PartitionLearner
	if guarded {
		learner, err = grant.OpenGuardedPartitionLearner(binding, guardCfg, dataDir)
	} else {
		learner, err = grant.OpenPartitionLearner(grant.PartitionLearnerConfig{
			Endpoint:        endpoint,
			Token:           token,
			ProviderID:      providerID,
			RefreshInterval: refresh,
			LongPollWait:    longPollWait,
			DataDir:         dataDir,
		})
	}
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
		Handler:           newPartitionLearnerMux(providerID, learner, maxStaleness, appAuthKey, pepClientID),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 2)
	stopGRPC := func() {}
	if pdpListener != nil {
		verifier := grant.NewJWKSVerifier(jwtCfg, nil)
		partitionPDP, err := grant.NewPartitionPDP(learner, verifier, grant.PartitionPDPConfig{
			PEPClientID:  pepClientID,
			MaxStaleness: maxStaleness,
		})
		if err != nil {
			return err
		}
		stopGRPC = pdpCfg.Start(pdpListener, partitionPDP, appAuthKey, errCh)
		defer stopGRPC()
	}
	go func() { errCh <- server.Serve(httpListener) }()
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
