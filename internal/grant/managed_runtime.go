package grant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedruntime"
)

const managedRuntimeProfilePath = "/etc/rhiza/managed/runtime.json"

// ManagedModeRequested reports whether Grant was started as an Operator-managed
// embedded application via RHIZA_APP_MODE=managed.
func ManagedModeRequested() bool {
	return os.Getenv("RHIZA_APP_MODE") == "managed"
}

type managedProfileFile struct {
	Storage struct {
		ObjStoreProvider  string `json:"objstore_provider"`
		ObjStoreEndpoint  string `json:"objstore_endpoint"`
		ObjStoreBucket    string `json:"objstore_bucket"`
		ObjStorePrefix    string `json:"objstore_prefix"`
		ObjStoreRegion    string `json:"objstore_region"`
		ObjStoreInsecure  bool   `json:"objstore_insecure"`
		ObjStoreAccessKey string `json:"objstore_access_key"`
		ObjStoreSecretKey string `json:"objstore_secret_key"`
	} `json:"Storage"`
}

// OpenManagedStore opens Grant's embedded SQL store via Rhiza's managed runtime
// so the Rhiza Operator owns identity, bootstrap, quorum recovery, and fencing.
func OpenManagedStore(ctx context.Context, cfg Config) (*Store, error) {
	rt, err := managedruntime.OpenFromEnvironment(ctx)
	if err != nil {
		return nil, fmt.Errorf("open managed Rhiza runtime: %w", err)
	}
	data, readErr := os.ReadFile(managedRuntimeProfilePath)
	if readErr != nil {
		if !errors.Is(readErr, os.ErrNotExist) {
			slog.Warn("failed to read managed runtime profile for S3 backup config", "path", managedRuntimeProfilePath, "error", readErr)
		}
	} else {
		var profile managedProfileFile
		if unmarshalErr := json.Unmarshal(data, &profile); unmarshalErr != nil {
			slog.Warn("failed to decode managed runtime profile for S3 backup config", "path", managedRuntimeProfilePath, "error", unmarshalErr)
		} else {
			r := &cfg.Database.Rhiza
			if r.ObjStoreProvider == "" && profile.Storage.ObjStoreProvider != "" {
				r.ObjStoreProvider = profile.Storage.ObjStoreProvider
				r.ObjStoreEndpoint = profile.Storage.ObjStoreEndpoint
				r.ObjStoreBucket = profile.Storage.ObjStoreBucket
				r.ObjStorePrefix = profile.Storage.ObjStorePrefix
				r.ObjStoreRegion = profile.Storage.ObjStoreRegion
				r.ObjStoreInsecure = profile.Storage.ObjStoreInsecure
				r.ObjStoreAccessKey = profile.Storage.ObjStoreAccessKey
				r.ObjStoreSecretKey = profile.Storage.ObjStoreSecretKey
			}
		}
	}
	if cfg.Database.BackupDir == "" || cfg.Database.BackupDir == "/var/lib/grant/backups" {
		cfg.Database.BackupDir = filepath.Join(os.TempDir(), "grant-backups")
	}
	return &Store{managed: rt, cfg: cfg}, nil
}

// WaitForManagedReady waits until the Operator-managed node has been admitted
// and reached readiness without crashing the joining peer process. When the
// schema already exists (scale-out, replacement, or restart), it skips
// redundant Migrate calls.
func (s *Store) WaitForManagedReady(ctx context.Context) error {
	if s.managed == nil {
		return nil
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := s.managed.Host().Ready(ctx); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	err := s.VerifySchema(ctx)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !strings.Contains(strings.ToLower(err.Error()), "no such table") && !strings.Contains(strings.ToLower(err.Error()), "incomplete") {
		return err
	}
	return s.Migrate(ctx)
}

// WrapRecoveryProbe reserves authenticated GET /recovery/probe on the app HTTP
// mux when running under Rhiza managed mode.
func (s *Store) WrapRecoveryProbe(next http.Handler) http.Handler {
	if s == nil || s.managed == nil {
		return next
	}
	return managedruntime.GuardProbeHandler(next, s.managed.Host().GuardProbe)
}

// IsManaged reports whether this Store runs inside Rhiza managed runtime mode.
func (s *Store) IsManaged() bool {
	return s != nil && s.managed != nil
}

func (s *Store) hasLocalDB() bool {
	return s.db != nil || s.managed != nil
}

func (s *Store) dbQuery(ctx context.Context, req rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	if s.managed != nil {
		return s.managed.Host().Query(ctx, req)
	}
	return s.db.Query(ctx, req)
}

func (s *Store) dbExecute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	if s.managed != nil {
		return s.managed.Host().Execute(ctx, req)
	}
	return s.db.Execute(ctx, req)
}

func (s *Store) dbMigrate(ctx context.Context, migrations []rhiza.Migration) error {
	if s.managed != nil {
		return s.managed.Host().Migrate(ctx, migrations)
	}
	return s.db.Migrate(ctx, migrations)
}
