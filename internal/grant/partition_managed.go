//go:build s3 || gcs || azure

package grant

import (
	"context"

	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/partition"
	"github.com/mrchypark/rhiza/pkg/partitionclient"
)

func managedPartitionSource(h *managedsql.Host, partitionID, table string) (partitionclient.Source, error) {
	src, err := partition.ManagedSource(h, partitionID, table)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (partitionclient.Snapshot, error) {
		snap, err := src(ctx)
		if err != nil {
			return partitionclient.Snapshot{}, err
		}
		return partitionclient.Snapshot(snap), nil
	}, nil
}
