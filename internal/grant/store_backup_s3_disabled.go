//go:build !s3

package grant

import (
	"context"
	"fmt"
)

func (s *Store) uploadBackupS3(_ context.Context, _, _ string) error {
	return fmt.Errorf("s3 object storage support is disabled in this build (rebuild with -tags s3)")
}

func (s *Store) ListBackupsS3(_ context.Context) ([]BackupInfo, error) {
	if s.cfg.Database.Rhiza.ObjStoreProvider != "s3" {
		return []BackupInfo{}, nil
	}
	return nil, fmt.Errorf("s3 object storage support is disabled in this build (rebuild with -tags s3)")
}
