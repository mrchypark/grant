//go:build !s3

package grant

import (
	"context"
	"fmt"
)

func PrepareClusterRestore(_ context.Context, _ Config, _ StoreSnapshot) error {
	return fmt.Errorf("cluster restore requires s3 support (rebuild with -tags s3)")
}

func clusterRestorePreflight(_ context.Context, cfg Config) (*StoreSnapshot, error) {
	if cfg.Database.ClusterRestoreSnapshot != "" || cfg.Database.Rhiza.ObjStoreProvider == "s3" {
		return nil, fmt.Errorf("s3 object storage support is disabled in this build (rebuild with -tags s3)")
	}
	return nil, nil
}

func (s *Store) activateClusterRestore(_ context.Context, _ StoreSnapshot) error {
	return fmt.Errorf("cluster restore requires s3 support (rebuild with -tags s3)")
}
