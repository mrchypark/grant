//go:build gcs

package grant

import (
	"context"
	"fmt"

	"cloud.google.com/go/storage"
	"github.com/mrchypark/rhiza"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

func restoreNamespaceEmptyGCS(ctx context.Context, c rhiza.Config, occupied func(string) bool, failure func() error) error {
	if c.ObjStoreEndpoint != "" || c.ObjStoreInsecure {
		return fmt.Errorf("restore GCS does not accept endpoint or insecure config overrides")
	}
	if err := restoreGCSEmulatorPreflight(c); err != nil {
		return err
	}
	var options []option.ClientOption
	if c.ObjStoreServiceAccount != "" {
		options = append(options, option.WithCredentialsJSON([]byte(c.ObjStoreServiceAccount)))
	}
	client, err := storage.NewClient(ctx, options...)
	if err != nil {
		return failure()
	}
	defer client.Close()
	objects := client.Bucket(c.ObjStoreBucket).Objects(ctx, &storage.Query{Prefix: c.ObjStorePrefix})
	for {
		item, err := objects.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return failure()
		}
		if occupied(item.Name) {
			return fmt.Errorf("restore object namespace is occupied")
		}
	}
	return nil
}
