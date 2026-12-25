package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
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

func parsePartitionProvidersJSON(raw []byte) (map[string]string, error) {
	var providers map[string]string
	if err := json.Unmarshal(raw, &providers); err != nil {
		return nil, err
	}
	if len(providers) == 0 {
		return nil, fmt.Errorf("partition providers map must contain at least one provider")
	}
	return providers, nil
}

func loadPartitionProvidersFromEnv() (providers map[string]string, filePath string, initialHash [32]byte, err error) {
	filePath = strings.TrimSpace(os.Getenv("GRANT_PARTITION_PROVIDERS_FILE"))
	multiRaw := strings.TrimSpace(os.Getenv("GRANT_PARTITION_PROVIDERS_JSON"))
	providerID := strings.TrimSpace(os.Getenv("GRANT_PARTITION_PROVIDER"))
	token := os.Getenv("GRANT_PARTITION_TOKEN")

	if filePath != "" {
		if multiRaw != "" || providerID != "" || token != "" {
			return nil, "", initialHash, fmt.Errorf("GRANT_PARTITION_PROVIDERS_FILE cannot be combined with GRANT_PARTITION_PROVIDERS_JSON, GRANT_PARTITION_PROVIDER, or GRANT_PARTITION_TOKEN")
		}
		raw, readErr := os.ReadFile(filePath)
		if readErr != nil {
			return nil, "", initialHash, fmt.Errorf("read GRANT_PARTITION_PROVIDERS_FILE: %w", readErr)
		}
		providers, err = parsePartitionProvidersJSON(raw)
		if err != nil {
			return nil, "", initialHash, fmt.Errorf("invalid GRANT_PARTITION_PROVIDERS_FILE: %w", err)
		}
		return providers, filePath, sha256.Sum256(raw), nil
	}
	if multiRaw != "" {
		if providerID != "" || token != "" {
			return nil, "", initialHash, fmt.Errorf("GRANT_PARTITION_PROVIDERS_JSON cannot be combined with GRANT_PARTITION_PROVIDER or GRANT_PARTITION_TOKEN")
		}
		providers, err = parsePartitionProvidersJSON([]byte(multiRaw))
		if err != nil {
			return nil, "", initialHash, fmt.Errorf("invalid GRANT_PARTITION_PROVIDERS_JSON: %w", err)
		}
		return providers, "", initialHash, nil
	}
	if providerID == "" && token == "" {
		return nil, "", initialHash, nil
	}
	if providerID == "" || token == "" {
		return nil, "", initialHash, fmt.Errorf("both GRANT_PARTITION_PROVIDER and GRANT_PARTITION_TOKEN are required when either is set")
	}
	return map[string]string{providerID: token}, "", initialHash, nil
}

func watchPartitionProvidersFile(ctx context.Context, filePath string, initialHash [32]byte, reg *grant.PartitionTokenRegistry, store *grant.Store, interval time.Duration) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	lastHash := initialHash
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			raw, err := os.ReadFile(filePath)
			if err != nil {
				slog.Warn("partition providers file reload skipped: read failed", "file", filePath, "error", err)
				continue
			}
			hash := sha256.Sum256(raw)
			if hash == lastHash {
				continue
			}
			providers, err := parsePartitionProvidersJSON(raw)
			if err != nil {
				slog.Warn("partition providers file reload skipped: invalid JSON", "file", filePath, "error", err)
				continue
			}
			added, err := reg.Update(providers)
			if err != nil {
				slog.Warn("partition providers file reload skipped: invalid entries", "file", filePath, "error", err)
				continue
			}
			lastHash = hash
			sort.Strings(added)
			for _, id := range added {
				rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				if _, err := store.RefreshProviderAuthzProjection(rctx, id); err != nil {
					slog.Warn("initial partition projection refresh skipped for hot-reloaded provider", "provider", id, "error", err)
				}
				cancel()
			}
			slog.Info("partition providers file reloaded", "file", filePath, "providers", len(providers), "added", added)
		}
	}
}

func mountVoterPartitionRoutes(ctx context.Context, base http.Handler, store *grant.Store, masterKey string) (http.Handler, error) {
	providers, filePath, initialHash, err := loadPartitionProvidersFromEnv()
	if err != nil {
		return nil, err
	}
	if len(providers) == 0 {
		return base, nil
	}
	if cacheDir := strings.TrimSpace(os.Getenv("GRANT_PARTITION_CACHE_DIR")); cacheDir != "" {
		var maxBytes int64
		if raw := strings.TrimSpace(os.Getenv("GRANT_PARTITION_CACHE_MAX_BYTES")); raw != "" {
			parsed, parseErr := strconv.ParseInt(raw, 10, 64)
			if parseErr != nil || parsed <= 0 {
				return nil, fmt.Errorf("invalid GRANT_PARTITION_CACHE_MAX_BYTES")
			}
			maxBytes = parsed
		}
		if err := store.ConfigurePartitionFeedCache(cacheDir, maxBytes); err != nil {
			return nil, err
		}
	}
	reg, err := store.NewPartitionTokenRegistry(providers)
	if err != nil {
		return nil, fmt.Errorf("mount partition handler: %w", err)
	}
	partHandler := reg.Handler()
	providerIDs := reg.Providers()
	sort.Strings(providerIDs)

	// Seed projections on voter boot so restarting after a crash or restore
	// never leaves /partition permanently stale until the next mutation.
	for _, id := range providerIDs {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if _, err := store.RefreshProviderAuthzProjection(rctx, id); err != nil {
			slog.Warn("initial partition projection refresh skipped; run POST /ops/partition/refresh after provisioning", "provider", id, "error", err)
		}
		cancel()
	}

	if filePath != "" {
		// Content-hash polling reliably detects Kubernetes Secret symlink swaps.
		go watchPartitionProvidersFile(ctx, filePath, initialHash, reg, store, 2*time.Second)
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
			targets := reg.Providers()
			sort.Strings(targets)
			if requested := strings.TrimSpace(r.URL.Query().Get("providerId")); requested != "" {
				if !reg.Has(requested) {
					http.Error(w, "unknown partition provider", http.StatusNotFound)
					return
				}
				targets = []string{requested}
			}
			total := 0
			refreshed := make(map[string]int, len(targets))
			for _, id := range targets {
				count, err := store.RefreshProviderAuthzProjection(r.Context(), id)
				if err != nil {
					slog.Warn("partition projection refresh failed", "provider", id, "error", err)
					http.Error(w, "projection refresh failed", http.StatusInternalServerError)
					return
				}
				refreshed[id] = count
				total += count
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			resp := map[string]any{"rows": total, "providers": refreshed}
			if len(targets) == 1 {
				resp["providerId"] = targets[0]
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		base.ServeHTTP(w, r)
	}), nil
}
