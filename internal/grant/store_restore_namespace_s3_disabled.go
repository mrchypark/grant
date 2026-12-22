//go:build !s3

package grant

import (
	"context"
	"fmt"

	"github.com/mrchypark/rhiza"
)

func restoreNamespaceEmptyS3(_ context.Context, _ rhiza.Config, _ func(string) bool, _ func() error) error {
	return fmt.Errorf("s3 object storage support is disabled in this build (rebuild with -tags s3)")
}
