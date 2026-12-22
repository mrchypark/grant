//go:build s3

package grant

import (
	"context"
	"fmt"

	"github.com/minio/minio-go/v7"
	"github.com/mrchypark/rhiza"
)

func restoreNamespaceEmptyS3(ctx context.Context, c rhiza.Config, occupied func(string) bool, failure func() error) error {
	if c.ObjStoreAccessKey == "" || c.ObjStoreSecretKey == "" {
		return fmt.Errorf("restore S3 listing requires explicit access and secret keys")
	}
	client, err := (&Store{cfg: Config{Database: DatabaseConfig{Rhiza: c}}}).backupS3()
	if err != nil {
		return failure()
	}
	for item := range client.ListObjects(ctx, c.ObjStoreBucket, minio.ListObjectsOptions{Prefix: c.ObjStorePrefix, Recursive: true}) {
		if item.Err != nil {
			return failure()
		}
		if occupied(item.Key) {
			return fmt.Errorf("restore object namespace is occupied")
		}
	}
	return nil
}
