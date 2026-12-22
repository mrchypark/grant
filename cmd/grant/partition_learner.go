package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"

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

func mountVoterPartitionRoutes(base http.Handler, store *grant.Store, masterKey string) (http.Handler, error) {
	providerID := os.Getenv("GRANT_PARTITION_PROVIDER")
	token := os.Getenv("GRANT_PARTITION_TOKEN")
	if providerID == "" && token == "" {
		return base, nil
	}
	if providerID == "" || token == "" {
		return nil, fmt.Errorf("both GRANT_PARTITION_PROVIDER and GRANT_PARTITION_TOKEN are required when either is set")
	}
	partHandler, err := store.PartitionHandler(providerID, token)
	if err != nil {
		return nil, fmt.Errorf("mount partition handler for provider %q: %w", providerID, err)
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
	}), nil
}
