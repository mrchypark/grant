package grant

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/mrchypark/rhiza/pkg/partition"
)

// DB.Query caps the result at 10,000 rows. Aggregate inside ONE strong
// statement, not independent LIMIT/OFFSET reads. JSON is SQLite-local:
// only an ordinary typed SDK snapshot crosses the network.
func (s *Store) directPartitionSnapshot(ctx context.Context, sourceID, providerID string) (partition.Snapshot, error) {
	const columns = "partition_id,entry_key,entry_kind,organization_id,subject_type,subject_id,application_id,action_id,resource_type,resource_id,allow,valid_from,valid_until,payload_json"
	// Keep each result cell under the separate 1 MiB SQL cell ceiling
	// for ordinary projection rows. A larger group fails the whole read.
	const query = "SELECT json_group_array(json_array(" + columns + ") ORDER BY seq) FROM (" +
		"SELECT " + columns + ", row_number() OVER (ORDER BY rowid) AS seq FROM provider_authz_projection WHERE partition_id COLLATE BINARY = ? ORDER BY rowid LIMIT ?) GROUP BY (seq-1)/16 ORDER BY (seq-1)/16"
	result, err := s.QueryRaw(ctx, ReadStrong, query, providerID, partitionMaxRows+1)
	if err != nil {
		return partition.Snapshot{}, err
	}
	cols := strings.Split(columns, ",")
	rows := make([][]any, 0, len(result.Rows)*16)
	remaining := partitionMaxBytes
	for _, group := range result.Rows {
		if err := ctx.Err(); err != nil {
			return partition.Snapshot{}, err
		}
		if len(group) != 1 {
			return partition.Snapshot{}, fmt.Errorf("invalid projection aggregate")
		}
		raw, ok := group[0].(string)
		if !ok || len(raw) > remaining || !utf8.ValidString(raw) {
			return partition.Snapshot{}, fmt.Errorf("invalid or oversized projection aggregate")
		}
		remaining -= len(raw)
		var batch [][]any
		if err := json.Unmarshal([]byte(raw), &batch); err != nil {
			return partition.Snapshot{}, err
		}
		if len(batch) == 0 || len(batch) > 16 {
			return partition.Snapshot{}, fmt.Errorf("invalid projection batch size")
		}
		if len(rows)+len(batch) > partitionMaxRows {
			return partition.Snapshot{}, fmt.Errorf("partition exceeds %d rows", partitionMaxRows)
		}
		// SQLite JSON numbers decode as float64. Only allow is numeric.
		const allowColumn = 10
		for _, row := range batch {
			if len(row) != len(cols) || row[0] != providerID || (row[allowColumn] != float64(0) && row[allowColumn] != float64(1)) {
				return partition.Snapshot{}, fmt.Errorf("invalid projection row")
			}
			row[allowColumn] = int64(row[allowColumn].(float64))
		}
		rows = append(rows, batch...)
	}
	return partition.Snapshot{SourceID: sourceID, Partition: providerID, Table: AuthzProjectionTable, Slot: result.AppliedSlot, Columns: cols, Rows: rows}, nil
}
