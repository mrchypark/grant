//go:build !azure

package grant

import (
	"context"
	"fmt"

	"github.com/mrchypark/rhiza"
)

func restoreNamespaceEmptyAzure(_ context.Context, _ rhiza.Config, _ func(string) bool, _ func() error) error {
	return fmt.Errorf("azure object storage support is disabled in this build (rebuild with -tags azure)")
}
