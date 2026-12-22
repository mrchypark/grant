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

func loadPartitionProvidersFromEnv() (map[string]string, error) {
	multiRaw := strings.TrimSpace(os.Getenv("GRANT_PARTITION_PROVIDERS_JSON"))
	providerID := strings.TrimSpace(os.Getenv("GRANT_PARTITION_PROVIDER"))
	token := os.Getenv("GRANT_PARTITION_TOKEN")
	if multiRaw != "" {
		if providerID != "" || token != "" {
			return nil, fmt.Errorf("GRANT_PARTITION_PROVIDERS_JSON cannot be combined with GRANT_PARTITION_PROVIDER or GRANT_PARTITION_TOKEN")
		}
		var providers map[string]string
		if err := json.Unmarshal([]byte(multiRaw), &providers); err != nil {
			return nil, fmt.Errorf("invalid GRANT_PARTITION_PROVIDERS_JSON: %w", err)
		}
		if len(providers) == 0 {
			return nil, fmt.Errorf("GRANT_PARTITION_PROVIDERS_JSON must contain at least one provider")
		}
		return providers, nil
	}
	if providerID == "" && token == "" {
		return nil, nil
	}
	if providerID == "" || token == "" {
		return nil, fmt.Errorf("both GRANT_PARTITION_PROVIDER and GRANT_PARTITION_TOKEN are required when either is set")
	}
	return map[string]string{providerID: token}, nil
}

func mountVoterPartitionRoutes(ctx context.Context, base http.Handler, store *grant.Store, masterKey string) (http.Handler, error) {
	providers, err := loadPartitionProvidersFromEnv()
	if err != nil {
		return nil, err
	}
	if len(providers) == 0 {
		return base, nil
	}
	partHandler, err := store.MultiPartitionHandler(providers)
	if err != nil {
		return nil, fmt.Errorf("mount partition handler: %w", err)
	}
	providerIDs := make([]string, 0, len(providers))
	for id := range providers {
		providerIDs = append(providerIDs, id)
	}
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
			targets := providerIDs
			if requested := strings.TrimSpace(r.URL.Query().Get("providerId")); requested != "" {
				if _, ok := providers[requested]; !ok {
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
