package grant

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/mrchypark/rhiza/pkg/partition"
)

// Materialize each row once in a single strong statement. DB.Query permits
// 10,000 rows and 16 MiB including result overhead. Reserve 4 MiB for framing
// and working memory; wider or longer results use the original 16-row cells.
// Never retry or assemble a snapshot from different applied slots.
func (s *Store) directPartitionSnapshot(ctx context.Context, sourceID, providerID string) (partition.Snapshot, error) {
	const columns = "partition_id,entry_key,entry_kind,organization_id,subject_type,subject_id,application_id,action_id,resource_type,resource_id,allow,valid_from,valid_until,payload_json"
	const query = `WITH payload AS MATERIALIZED (
    SELECT rowid AS pos, json_array(` + columns + `) AS raw
    FROM provider_authz_projection WHERE partition_id COLLATE BINARY = ?
    ORDER BY rowid LIMIT ?
), size AS MATERIALIZED (
    SELECT count(*) > 10000 OR sum(length(CAST(raw AS BLOB))) > 12 * 1024 * 1024 AS big
    FROM payload
)
SELECT * FROM (
    SELECT raw FROM payload ORDER BY pos
    LIMIT (SELECT CASE WHEN big THEN 0 ELSE 10000 END FROM size)
)
UNION ALL
SELECT * FROM (
    SELECT '[' || group_concat(raw, ',' ORDER BY seq) || ']' FROM (
        SELECT raw, row_number() OVER (ORDER BY pos) AS seq FROM payload
        LIMIT (SELECT CASE WHEN big THEN ? ELSE 0 END FROM size)
    ) GROUP BY (seq-1)/16 ORDER BY (seq-1)/16
)`
	result, err := s.QueryRaw(ctx, ReadStrong, query, providerID, partitionMaxRows+1, partitionMaxRows+1)
	if err != nil {
		return partition.Snapshot{}, err
	}
	cols := strings.Split(columns, ",")
	// SQLite emits ["partition",...] for individual rows and [[...],...]
	// for batches. Keep the original byte accounting even for single rows.
	width := 16
	if len(result.Rows) > 0 && len(result.Rows[0]) == 1 {
		first, _ := result.Rows[0][0].(string)
		if strings.HasPrefix(first, `["`) {
			width = 1
		}
	}
	// Bound preallocation before decoding. Only the final group may be partial.
	if len(result.Rows) > (partitionMaxRows+width-1)/width {
		return partition.Snapshot{}, fmt.Errorf("partition exceeds %d rows", partitionMaxRows)
	}
	rows := make([][]any, len(result.Rows)*width)
	cells := make([]any, len(rows)*len(cols))
	for j := range rows {
		start := j * len(cols)
		rows[j] = cells[start : start : start+len(cols)]
	}
	rows = rows[:0]
	remaining := partitionMaxBytes
	var buf []byte
	var groupBytes int
	var batch [][]any
	for i, group := range result.Rows {
		if err := ctx.Err(); err != nil {
			return partition.Snapshot{}, err
		}
		if len(group) != 1 {
			return partition.Snapshot{}, fmt.Errorf("invalid projection aggregate")
		}
		raw, ok := group[0].(string)
		if !ok || len(raw) > 1<<20 || len(raw) > remaining || !utf8.ValidString(raw) {
			return partition.Snapshot{}, fmt.Errorf("invalid or oversized projection aggregate")
		}
		remaining -= len(raw)
		buf = append(buf[:0], raw...)
		batch = rows[len(rows) : len(rows)+width : len(rows)+width]
		if width == 1 {
			// Include the brackets and commas of each original 16-row cell.
			framing := 1
			if i%16 == 0 {
				groupBytes = 0
				framing = 2
			}
			groupBytes += len(raw) + framing
			remaining -= framing
			if groupBytes > 1<<20 || remaining < 0 {
				return partition.Snapshot{}, fmt.Errorf("oversized projection aggregate")
			}
			if err := json.Unmarshal(buf, &batch[0]); err != nil {
				return partition.Snapshot{}, err
			}
		} else {
			if err := json.Unmarshal(buf, &batch); err != nil {
				return partition.Snapshot{}, err
			}
		}
		if len(batch) == 0 || len(batch) > width || (len(batch) < width && i+1 != len(result.Rows)) {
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
		rows = rows[:len(rows)+len(batch)]
	}
	return partition.Snapshot{SourceID: sourceID, Partition: providerID, Table: AuthzProjectionTable, Slot: result.AppliedSlot, Columns: cols, Rows: rows}, nil
}
