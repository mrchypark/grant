//go:build !gcs

package grant

import (
	"context"
	"fmt"

	"github.com/mrchypark/rhiza"
)

func restoreNamespaceEmptyGCS(_ context.Context, _ rhiza.Config, _ func(string) bool, _ func() error) error {
	return fmt.Errorf("gcs object storage support is disabled in this build (rebuild with -tags gcs)")
}
