//go:build s3 || gcs || azure

package grant

import (
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/partition"
)

func managedPartitionSource(h *managedsql.Host, partitionID, table string) (partition.Source, error) {
	return partition.ManagedSourceWithLimits(h, partitionID, table, partitionMaxRows, partitionMaxBytes)
}
