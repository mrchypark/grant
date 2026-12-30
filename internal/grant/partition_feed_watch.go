package grant

import (
	"context"
	"maps"
	"os"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

// Owned by the watcher goroutine. This is a hint baseline, never an
// authorization proof. A nil revisions map means broadcast.
type feedRevisionTracker struct {
	slot      uint64
	revisions map[string]string
}

func (s *Store) partitionWatchScopes() []partition.Scope {
	s.feedMu.Lock()
	defer s.feedMu.Unlock()
	scopes := make([]partition.Scope, 0, len(s.feedScopes))
	for _, sc := range s.feedScopes {
		scopes = append(scopes, sc)
	}
	return scopes
}

func (s *Store) readFeedRevisions(ctx context.Context) feedRevisionTracker {
	// Never infer deletions from a possibly truncated result. Invalid status
	// rows must be visible as invalid, not filtered out as absent.
	const limit = 10000
	res, err := s.QueryRaw(ctx, ReadStrong, `SELECT partition_id,
		CASE WHEN entry_key='provider:' || partition_id AND subject_type='normalized_v2'
		     AND json_type(payload_json,'$.revision')='text'
		     THEN json_extract(payload_json,'$.revision') END
		FROM provider_authz_projection WHERE entry_kind='provider_status' LIMIT ?`, limit)
	if err != nil || len(res.Rows) >= limit || res.AppliedSlot == 0 {
		return feedRevisionTracker{}
	}
	revs := make(map[string]string, len(res.Rows))
	for _, row := range res.Rows {
		if len(row) != 2 {
			return feedRevisionTracker{}
		}
		id, _ := row[0].(string)
		rev, _ := row[1].(string)
		if id == "" || revs[id] != "" || !validPartitionRevision(rev) {
			return feedRevisionTracker{}
		}
		revs[id] = rev
	}
	return feedRevisionTracker{res.AppliedSlot, revs}
}

func (last *feedRevisionTracker) wake(ctx context.Context, event uint64,
	read func(context.Context) feedRevisionTracker, scopes func() []partition.Scope,
	notify func(partition.Scope, uint64)) {
	var start time.Time
	if os.Getenv("GRANT_PARTITION_TIMING") == "1" {
		start = time.Now()
	}
	// Measure from the original watch event through each actual hint.
	// A read-ahead may change the hint slot, not the triggering event.
	hint := func(sc partition.Scope, slot uint64) {
		notify(sc, slot)
		if !start.IsZero() {
			end := time.Now()
			partitionTimingAt("watch", sc.Partition, event, start, end, 0)
			if slot != event {
				partitionTimingAt("watch_hint", sc.Partition, slot, start, end, 0)
			}
		}
	}
	// Bound the optimization, not the SDK's periodic resync. A timed-out
	// lookup falls back to the original event, with no baseline advancement.
	query, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	next := read(query)
	failed := query.Err() != nil
	cancel()
	if ctx.Err() != nil {
		return
	}
	all := scopes()
	if failed || next.revisions == nil || next.slot < event || next.slot < last.slot || event == 0 {
		*last = feedRevisionTracker{}
		for _, sc := range all {
			hint(sc, event)
		}
		return
	}

	// The strong snapshot may already include later events. Publish at
	// its actual slot before treating any of those events as covered.
	unchanged := maps.Equal(last.revisions, next.revisions)
	broadcast := last.revisions == nil || (next.slot == last.slot && !unchanged)
	for _, sc := range all {
		// A previously present status disappearing is a targeted removal.
		if last.revisions[sc.Partition] == "" && next.revisions[sc.Partition] == "" {
			broadcast = true
			break
		}
	}
	if unchanged && !broadcast {
		if event <= last.slot {
			return // already covered; do not advance on a duplicate hint
		}
		broadcast = true // unexplained projection write
	}
	for _, sc := range all {
		if broadcast || last.revisions[sc.Partition] != next.revisions[sc.Partition] {
			hint(sc, next.slot)
		}
	}
	*last = next
}
