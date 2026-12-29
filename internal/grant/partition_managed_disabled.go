//go:build !(s3 || gcs || azure)

package grant

import (
	"fmt"

	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/partition"
)

func managedPartitionSource(_ *managedsql.Host, _, _ string) (partition.Source, error) {
	return nil, fmt.Errorf("managed voter partition source is disabled in lightweight no-objstore build")
}
