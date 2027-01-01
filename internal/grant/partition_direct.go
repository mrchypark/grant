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

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/partition"
)

const directProjectionColumns = "partition_id,entry_key,entry_kind,organization_id,subject_type,subject_id,application_id,action_id,resource_type,resource_id,allow,valid_from,valid_until,payload_json"

// DB.Query allows 10,000 rows and 16 MiB including result overhead. Keep
// the small (up to 12 MiB ungrouped), dense and sparse paths mutually
// exclusive in one strong statement. For large partitions, count at most
// max+1 matching keys. Unique rowids fill [lo, hi] iff the span equals
// the count and the probe did not overflow. Only then can we stream
// 16-row ranges relative to lo without sorting or numbering all keys.
// Gaps or overflow require the ordered sparse path, including its extra
// row for detecting truncation.
func (s *Store) directPartitionSnapshot(ctx context.Context, sourceID, providerID string) (partition.Snapshot, error) {
	sqlStart := time.Now()
	const query = `WITH large AS MATERIALIZED (
    SELECT EXISTS(SELECT 1 FROM provider_authz_projection
                  WHERE partition_id COLLATE BINARY = ? LIMIT 1 OFFSET 10000) AS big
), dense AS MATERIALIZED (
    SELECT min(rid) AS lo, max(rid) AS hi FROM (
        SELECT rowid AS rid FROM provider_authz_projection WHERE partition_id COLLATE BINARY = ?
        LIMIT (SELECT CASE WHEN big THEN ? ELSE 0 END FROM large)
    )
    HAVING count(*) BETWEEN 1 AND ? AND max(rid)-min(rid) = count(*)-1
), payload AS MATERIALIZED (
    SELECT rowid AS pos, json_array(` + directProjectionColumns + `) AS raw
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
    SELECT (
        SELECT '[' || group_concat(json_array(` + directProjectionColumns + `), ',' ORDER BY rowid) || ']'
        FROM provider_authz_projection NOT INDEXED
        WHERE rowid BETWEEN first AND CASE WHEN hi-first < 16 THEN hi ELSE first+15 END
          AND partition_id COLLATE BINARY = ?
    ) FROM (
        SELECT rowid AS first, (SELECT hi FROM dense) AS hi
        FROM provider_authz_projection NOT INDEXED
        WHERE rowid BETWEEN (SELECT lo FROM dense) AND (SELECT hi FROM dense)
          AND (rowid-(SELECT lo FROM dense))%16 = 0
    ) ORDER BY first
)
UNION ALL
SELECT * FROM (
    SELECT '[' || group_concat((
        SELECT json_array(` + directProjectionColumns + `) FROM provider_authz_projection WHERE rowid = rid
    ), ',' ORDER BY seq) || ']' FROM (
        SELECT rowid AS rid, row_number() OVER (ORDER BY rowid) AS seq
        FROM provider_authz_projection WHERE partition_id COLLATE BINARY = ?
        ORDER BY rowid LIMIT (SELECT CASE WHEN big AND NOT EXISTS(SELECT 1 FROM dense) THEN ? ELSE 0 END FROM large)
    ) GROUP BY (seq-1)/16 ORDER BY (seq-1)/16
)`
	result, err := s.QueryRaw(ctx, ReadStrong, query,
		providerID, providerID, partitionMaxRows+1, partitionMaxRows, // large, dense
		providerID, providerID, providerID, partitionMaxRows+1) // small, ranges, sparse
	queryEnd := time.Now()
	if err != nil {
		snapshotTiming(ctx, "snapshot_sql_failed", providerID, result.AppliedSlot, sqlStart, queryEnd, len(result.Rows), snapshotFailureReason(err, "query_failed"))
		return partition.Snapshot{}, err
	}
	snapshotTiming(ctx, "snapshot_sql", providerID, result.AppliedSlot, sqlStart, queryEnd, len(result.Rows), "")
	return decodeDirectSnapshot(ctx, sourceID, providerID, result)
}

func decodeDirectSnapshot(ctx context.Context, sourceID, providerID string, result rhiza.QueryResponse) (partition.Snapshot, error) {
	decodeStart := time.Now()
	decodeStage := "snapshot_decode_failed"
	reason := ""
	var rows [][]any
	defer func() {
		snapshotTiming(ctx, decodeStage, providerID, result.AppliedSlot, decodeStart, time.Time{}, len(rows), reason)
	}()
	cols := strings.Split(directProjectionColumns, ",")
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
		reason = "row_limit"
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
			reason = snapshotFailureReason(err, "context_failed")
			return partition.Snapshot{}, err
		}
		if len(group) != 1 {
			reason = "aggregate_shape"
			return partition.Snapshot{}, fmt.Errorf("invalid projection aggregate")
		}
		raw, ok := group[0].(string)
		if !ok || len(raw) > 1<<20 || len(raw) > remaining || !utf8.ValidString(raw) {
			reason = "aggregate_invalid_or_oversized"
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
				reason = "byte_limit"
				return partition.Snapshot{}, fmt.Errorf("oversized projection aggregate")
			}
		}
		input.Reset()
		input.WriteString(raw)
		decoder.Reset(&input)
		n, err := decodeProjectionBatch(decoder, rows[len(rows):len(rows)+width], providerID)
		if err != nil {
			reason = "projection_validation"
			return partition.Snapshot{}, err
		}
		if n < width && i+1 != len(result.Rows) {
			reason = "batch_size"
			return partition.Snapshot{}, fmt.Errorf("invalid projection batch size")
		}
		if len(rows)+n > partitionMaxRows {
			reason = "row_limit"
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
