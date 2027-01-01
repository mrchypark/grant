package grant

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

// Store-local and shared across registry reloads. Only the direct voter uses
// this cache. Every projection writer must rotate the provider's marker in
// the same transaction as its rows, including deletion of orphan bindings.
const directSnapshotBudget = 64 << 20
const directSnapshotCapacity = 128

type directSnapshotKey struct{ source, provider string }
type directSnapshotEntry struct {
	snapshot partition.Snapshot
	revision string
	size     int
	used     uint64
}
type directSnapshotCache struct {
	mu      sync.Mutex
	entries map[directSnapshotKey]directSnapshotEntry
	bytes   int
	clock   uint64
}

func (c *directSnapshotCache) get(k directSnapshotKey) directSnapshotEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries[k]
}

// The direct decoder emits only immutable strings, int64 and nil. Count
// backing arrays, boxed strings, payload bytes and a metadata allowance.
func directSnapshotBytes(s partition.Snapshot) int {
	size := 1024 + len(s.SourceID) + len(s.Partition) + len(s.Columns)*32
	for _, row := range s.Rows {
		size += 64 + len(row)*16
		for _, cell := range row {
			if v, ok := cell.(string); ok {
				size += 32 + len(v)
			}
		}
	}
	return size
}

func copyDirectSnapshot(s partition.Snapshot) partition.Snapshot {
	s.Columns = slices.Clone(s.Columns)
	rows := make([][]any, len(s.Rows))
	cells := make([]any, len(rows)*len(s.Columns))
	for i, row := range s.Rows {
		n := len(row)
		rows[i] = cells[:n:n]
		copy(rows[i], row)
		cells = cells[n:]
	}
	s.Rows = rows
	return s
}

// Record an observation even when not admitting rows. An overlapping source
// from a registry reload cannot move this key's high-water mark backwards.
// A new provider is admitted immediately; a changed revision has to survive
// a second full read before consuming space.
func (c *directSnapshotCache) record(k directSnapshotKey, stamp directSnapshotStamp, full *partition.Snapshot, size int) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[directSnapshotKey]directSnapshotEntry)
	}
	e, ok := c.entries[k]
	prev := directSnapshotStamp{e.snapshot.Slot, e.revision}
	if err := prev.observe(stamp.slot, stamp.revision); err != nil {
		return false, err
	}
	if !ok && len(c.entries) >= directSnapshotCapacity {
		c.evict(0)
	}
	c.clock++
	e.used = c.clock
	changed := ok && e.revision != stamp.revision
	if changed {
		c.bytes -= e.size
		e.snapshot, e.size = partition.Snapshot{}, 0
	}
	e.snapshot.Slot, e.revision = stamp.slot, stamp.revision
	c.entries[k] = e
	if full == nil || changed || e.size != 0 || stamp.revision == "" || size > directSnapshotBudget {
		return false, nil
	}
	if c.bytes+size > directSnapshotBudget {
		// Only displace one strictly larger entry. A scan of big,
		// rotating providers must not flush many small, stable ones.
		if !c.evict(size + 1) {
			return false, nil
		}
	}
	e.snapshot, e.size = *full, size
	c.bytes += size
	c.entries[k] = e
	return true, nil
}

func (c *directSnapshotCache) evict(minSize int) bool {
	var victim directSnapshotKey
	var oldest uint64
	for k, e := range c.entries {
		if e.size >= minSize && (oldest == 0 || e.used < oldest) {
			victim, oldest = k, e.used
		}
	}
	if oldest == 0 {
		return false
	}
	c.bytes -= c.entries[victim].size
	delete(c.entries, victim)
	return true
}

func directMarker(payload any) string {
	raw, ok := payload.(string)
	if !ok || !jsontext.Value(raw).IsValid() {
		return ""
	}
	var fields map[string]json.RawMessage
	var revision string
	if json.Unmarshal([]byte(raw), &fields) != nil || json.Unmarshal(fields["revision"], &revision) != nil || !validPartitionRevision(revision) {
		return ""
	}
	for key := range fields {
		if key != "revision" && strings.EqualFold(key, "revision") {
			return ""
		}
	}
	return revision
}

// The cold read's own marker is the only valid label for its rows. A
// preceding probe can race an agreement update or a complete rebuild.
func directSnapshotMarker(snap partition.Snapshot) string {
	var revision string
	for _, row := range snap.Rows {
		if len(row) != 14 || row[0] != snap.Partition || row[2] == "role_grant" {
			return ""
		}
		if row[2] != "provider_status" {
			continue
		}
		if revision != "" || row[1] != "provider:"+snap.Partition || row[4] != "normalized_v2" {
			return ""
		}
		revision = directMarker(row[13])
		if revision == "" {
			return ""
		}
	}
	return revision
}

type directSnapshotStamp struct {
	slot     uint64
	revision string
}

func (last *directSnapshotStamp) observe(slot uint64, rev string) error {
	if slot == 0 || slot < last.slot || slot == last.slot && rev != last.revision {
		return errors.New("partition snapshot slot regressed or revision changed at the same slot")
	}
	*last = directSnapshotStamp{slot, rev}
	return nil
}

func (s *Store) reusablePartitionSource(sourceID, providerID string) partition.Source {
	cache := &s.directSnapshots
	key := directSnapshotKey{sourceID, providerID}
	// Serialize only calls to this source; no store-wide lock over SQL.
	gate := make(chan struct{}, 1)
	var last directSnapshotStamp
	return func(ctx context.Context) (partition.Snapshot, error) {
		var empty partition.Snapshot
		if pinnedReadScope(ctx) != nil {
			return empty, errors.New("partition source requires independent strong read")
		}
		gateStart := time.Now()
		select {
		case gate <- struct{}{}:
			defer func() { <-gate }()
		case <-ctx.Done():
			snapshotTiming(ctx, "snapshot_gate_failed", providerID, 0, gateStart, time.Time{}, 0, snapshotFailureReason(ctx.Err(), "context_failed"))
			return empty, ctx.Err()
		}
		if err := ctx.Err(); err != nil {
			snapshotTiming(ctx, "snapshot_gate_failed", providerID, 0, gateStart, time.Time{}, 0, snapshotFailureReason(err, "context_failed"))
			return empty, err
		}
		snapshotTiming(ctx, "snapshot_gate", providerID, 0, gateStart, time.Time{}, 0, "")
		entry := cache.get(key)
		if entry.snapshot.Slot > last.slot {
			last = directSnapshotStamp{entry.snapshot.Slot, entry.revision}
		}
		if entry.size != 0 {
			start := time.Now()
			probe, err := s.QueryRaw(ctx, ReadStrong, `SELECT payload_json FROM provider_authz_projection
 WHERE partition_id=? AND entry_key=? AND entry_kind='provider_status' AND subject_type='normalized_v2'`, providerID, "provider:"+providerID)
			queryEnd := time.Now()
			if err != nil {
				snapshotTiming(ctx, "snapshot_probe_failed", providerID, probe.AppliedSlot, start, queryEnd, 0, snapshotFailureReason(err, "query_failed"))
				return empty, err
			}
			var rev string
			if len(probe.Rows) == 1 && len(probe.Rows[0]) == 1 {
				rev = directMarker(probe.Rows[0][0])
			}
			if err := last.observe(probe.AppliedSlot, rev); err != nil {
				return empty, err
			}
			if _, err := cache.record(key, last, nil, 0); err != nil {
				return empty, err
			}
			if rev == entry.revision {
				out := copyDirectSnapshot(entry.snapshot)
				out.Slot = probe.AppliedSlot
				if err := ctx.Err(); err != nil {
					return empty, err
				}
				snapshotTiming(ctx, "snapshot_reuse", providerID, out.Slot, start, queryEnd, len(out.Rows), "")
				return out, nil
			}
			snapshotTiming(ctx, "snapshot_probe", providerID, probe.AppliedSlot, start, queryEnd, len(probe.Rows), "")
		}
		snap, err := s.directPartitionSnapshot(ctx, sourceID, providerID)
		if err != nil {
			return empty, err
		}
		rev := directSnapshotMarker(snap)
		if err := last.observe(snap.Slot, rev); err != nil {
			return empty, err
		}
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		if entry.size != 0 { // A probe miss is not a second full observation.
			_, err = cache.record(key, last, nil, 0)
			if err != nil {
				return empty, err
			}
			return snap, nil
		}
		retained, err := cache.record(key, last, &snap, directSnapshotBytes(snap))
		if err != nil {
			return empty, err
		}
		if retained {
			return copyDirectSnapshot(snap), nil
		}
		return snap, nil
	}
}
