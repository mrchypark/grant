package grant

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mrchypark/rhiza/pkg/partition"
)

// DB.Query allows 10,000 rows and 16 MiB including result overhead. Probe
// only keys up to row 10,001, and use mutually exclusive LIMITs within one
// strong statement. Small partitions retain the 12 MiB ungrouped fast path.
// For larger ones sort only rowids and sequence numbers, fetching each
// payload by rowid at aggregation time in the very same snapshot.
func (s *Store) directPartitionSnapshot(ctx context.Context, sourceID, providerID string) (partition.Snapshot, error) {
	sqlStart := time.Now()
	const columns = "partition_id,entry_key,entry_kind,organization_id,subject_type,subject_id,application_id,action_id,resource_type,resource_id,allow,valid_from,valid_until,payload_json"
	const query = `WITH large AS MATERIALIZED (
    SELECT EXISTS(SELECT 1 FROM provider_authz_projection
                  WHERE partition_id COLLATE BINARY = ? LIMIT 1 OFFSET 10000) AS big
), payload AS MATERIALIZED (
    SELECT rowid AS pos, json_array(` + columns + `) AS raw
    FROM provider_authz_projection WHERE partition_id COLLATE BINARY = ?
    ORDER BY rowid LIMIT (SELECT CASE WHEN big THEN 0 ELSE 10000 END FROM large)
), size AS MATERIALIZED (
    SELECT sum(length(CAST(raw AS BLOB))) > 12 * 1024 * 1024 AS wide FROM payload
)
SELECT * FROM (
    SELECT raw FROM payload ORDER BY pos
    LIMIT (SELECT CASE WHEN wide THEN 0 ELSE 10000 END FROM size)
)
UNION ALL
SELECT * FROM (
    SELECT '[' || group_concat(raw, ',' ORDER BY seq) || ']' FROM (
        SELECT raw, row_number() OVER (ORDER BY pos) AS seq FROM payload
        LIMIT (SELECT CASE WHEN wide THEN 10000 ELSE 0 END FROM size)
    ) GROUP BY (seq-1)/16 ORDER BY (seq-1)/16
)
UNION ALL
SELECT * FROM (
    SELECT '[' || group_concat((
        SELECT json_array(` + columns + `) FROM provider_authz_projection WHERE rowid = rid
    ), ',' ORDER BY seq) || ']' FROM (
        SELECT rowid AS rid, row_number() OVER (ORDER BY rowid) AS seq
        FROM provider_authz_projection WHERE partition_id COLLATE BINARY = ?
        ORDER BY rowid LIMIT (SELECT CASE WHEN big THEN ? ELSE 0 END FROM large)
    ) GROUP BY (seq-1)/16 ORDER BY (seq-1)/16
)`
	result, err := s.QueryRaw(ctx, ReadStrong, query, providerID, providerID, providerID, partitionMaxRows+1)
	if err != nil {
		partitionTiming("snapshot_sql_failed", providerID, result.AppliedSlot, sqlStart, len(result.Rows))
		return partition.Snapshot{}, err
	}
	partitionTiming("snapshot_sql", providerID, result.AppliedSlot, sqlStart, len(result.Rows))
	decodeStart := time.Now()
	decodeStage := "snapshot_decode_failed"
	var rows [][]any
	defer func() {
		partitionTiming(decodeStage, providerID, result.AppliedSlot, decodeStart, len(rows))
	}()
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
	rows = make([][]any, len(result.Rows)*width)
	cells := make([]any, len(rows)*len(cols))
	for j := range rows {
		start := j * len(cols)
		rows[j] = cells[start : start+len(cols) : start+len(cols)]
	}
	rows = rows[:0]
	remaining := partitionMaxBytes
	var input bytes.Buffer
	decoder := jsontext.NewDecoder(&input)
	var groupBytes int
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
		}
		input.Reset()
		input.WriteString(raw)
		decoder.Reset(&input)
		n, err := decodeProjectionBatch(decoder, rows[len(rows):len(rows)+width], providerID)
		if err != nil {
			return partition.Snapshot{}, err
		}
		if n < width && i+1 != len(result.Rows) {
			return partition.Snapshot{}, fmt.Errorf("invalid projection batch size")
		}
		if len(rows)+n > partitionMaxRows {
			return partition.Snapshot{}, fmt.Errorf("partition exceeds %d rows", partitionMaxRows)
		}
		rows = rows[:len(rows)+n]
	}
	decodeStage = "snapshot_decode"
	return partition.Snapshot{SourceID: sourceID, Partition: providerID, Table: AuthzProjectionTable, Slot: result.AppliedSlot, Columns: cols, Rows: rows}, nil
}

// decodeProjectionBatch reads one SQLite row or a bounded array of rows
// directly into the snapshot. Never retain tokens across decoder reads.
func decodeProjectionBatch(dec *jsontext.Decoder, batch [][]any, providerID string) (int, error) {
	const allowColumn = 10
	grouped := len(batch) > 1
	if grouped {
		if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '[' {
			return 0, fmt.Errorf("invalid projection aggregate")
		}
	}
	n := 0
	for _, row := range batch {
		if grouped && dec.PeekKind() == ']' {
			break
		}
		if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '[' {
			return 0, fmt.Errorf("invalid projection row")
		}
		for j := range row {
			tok, err := dec.ReadToken()
			if err != nil {
				return 0, fmt.Errorf("invalid projection row")
			}
			// SQLite emits the INTEGER allow column as a literal 0 or 1.
			// Do not round a malformed numeric value through float64.
			if j == allowColumn {
				if tok.Kind() != '0' {
					return 0, fmt.Errorf("invalid projection row")
				}
				switch tok.String() {
				case "0":
					row[j] = int64(0)
				case "1":
					row[j] = int64(1)
				default:
					return 0, fmt.Errorf("invalid projection row")
				}
				continue
			}
			switch tok.Kind() {
			case '"':
				row[j] = tok.String()
			case 'n':
				row[j] = nil
			default:
				return 0, fmt.Errorf("invalid projection row")
			}
		}
		if tok, err := dec.ReadToken(); err != nil || tok.Kind() != ']' || row[0] != providerID {
			return 0, fmt.Errorf("invalid projection row")
		}
		n++
	}
	if grouped {
		if tok, err := dec.ReadToken(); err != nil || tok.Kind() != ']' || n == 0 {
			return 0, fmt.Errorf("invalid projection batch size")
		}
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return 0, fmt.Errorf("invalid projection aggregate")
	}
	return n, nil
}
