package grant

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"time"
)

const defaultPartitionMaxStaleness = 45 * time.Second
const partitionPublicationLimit = 125 * time.Millisecond

type partitionPublicationStats struct {
	wait, resumed, timeout, canceled                          atomic.Uint64
	expired, notReady, mismatch, noRevision, validationFailed atomic.Uint64
	rebaselines                                               atomic.Uint64
}

// PublicationMetrics returns a detached snapshot of cumulative local events.
// Counts cover freshness gates (including readiness) rather than unique RPCs;
// validation_failed counts background publisher errors, not rejected reads.
func (p *PartitionLearner) PublicationMetrics() map[string]uint64 {
	if p == nil {
		return nil
	}
	s := &p.publicationStats
	return map[string]uint64{
		"publication_wait":     s.wait.Load(),
		"publication_resumed":  s.resumed.Load(),
		"publication_timeout":  s.timeout.Load(),
		"publication_canceled": s.canceled.Load(),
		"age_expired":          s.expired.Load(),
		"not_ready":            s.notReady.Load(),
		"view_mismatch":        s.mismatch.Load(),
		"missing_revision":     s.noRevision.Load(),
		"validation_failed":    s.validationFailed.Load(),
		"rebaselines":          s.rebaselines.Load(),
	}
}

type partitionPublication struct {
	prior *installedPartitionRevision
	done  chan struct{}
}

func validPartitionRevision(revision string) bool {
	return revision != "" && len(revision) <= 256 && strings.TrimSpace(revision) == revision
}

// Publish the validated marker and its sync timestamp together. SourceID
// distinguishes guarded generations even when they reuse an applied slot.
type installedPartitionRevision struct {
	source   string
	slot     uint64
	revision string
	syncedAt time.Time
}

func (p *PartitionLearner) validatePartitionView(ctx context.Context) (*installedPartitionRevision, error) {
	status := p.Status()
	if !status.Ready {
		return nil, serviceError(503, "unavailable: partition not ready")
	}
	view := &installedPartitionRevision{source: status.SourceID, slot: status.AppliedSlot}
	// An empty feed before provisioning is a successful sync, not an
	// authorization snapshot. Reject missing, duplicate or mixed markers.
	res, err := p.queryLocal(ctx, `SELECT ps.entry_key, ps.payload_json, CASE WHEN `+partitionProviderSQL+` THEN 1 ELSE 0 END
 FROM provider_authz_projection ps WHERE ps.partition_id=? AND ps.entry_kind='provider_status' LIMIT 2`, p.providerID)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		empty, err := p.queryLocal(ctx, `SELECT 1 FROM provider_authz_projection LIMIT 1`)
		if err == nil && len(empty.Rows) == 0 && empty.AppliedSlot == view.slot {
			return view, nil
		}
	} else if len(res.Rows) == 1 && len(res.Rows[0]) == 3 && res.AppliedSlot == view.slot && res.Rows[0][0] == "provider:"+p.providerID && res.Rows[0][2] == int64(1) {
		raw, _ := res.Rows[0][1].(string)
		var marker struct {
			Revision string `json:"revision"`
		}
		if json.Unmarshal([]byte(raw), &marker) == nil && validPartitionRevision(marker.Revision) {
			view.revision = marker.Revision
			return view, nil
		}
	}
	return nil, serviceError(503, "unavailable: invalid partition projection; run POST /ops/partition/refresh on the upgraded voter and resync")
}

func (p *PartitionLearner) currentView(maxAge time.Duration) *installedPartitionRevision {
	view, _, _ := p.observeView(maxAge)
	return view
}

// Only a ready SDK view different from the still-fresh published one
// indicates a local swap. Never subscribe to an unchanged long poll.
func (p *PartitionLearner) observeView(maxAge time.Duration) (*installedPartitionRevision, *partitionPublication, *atomic.Uint64) {
	if p == nil {
		return nil, nil, nil
	}
	view := p.installed.Load()
	if p.currentLearner() == nil || view == nil {
		return nil, nil, &p.publicationStats.notReady
	}
	limit := p.maxStaleness
	if limit == 0 {
		limit = defaultPartitionMaxStaleness
	}
	if maxAge > 0 {
		limit = min(limit, maxAge)
	}
	if time.Since(view.syncedAt) > limit {
		return nil, nil, &p.publicationStats.expired
	}
	status := p.Status()
	if !status.Ready {
		return nil, nil, &p.publicationStats.notReady
	}
	if status.SourceID != view.source || status.AppliedSlot != view.slot {
		pub := p.publishing.Load()
		if pub != nil && pub.prior == view {
			return nil, pub, &p.publicationStats.mismatch
		}
		return nil, nil, &p.publicationStats.mismatch
	}
	return view, nil, nil
}

// Wait at most once across whole-decision retries. The notification is
// not a freshness proof: validation may have failed or the view expired.
func (p *PartitionLearner) readView(ctx context.Context, maxAge time.Duration, waited *bool) *installedPartitionRevision {
	if ctx.Err() != nil {
		return nil
	}
	view, pub, _ := p.observeView(maxAge)
	if view != nil {
		return view
	}
	wait := pub != nil && (waited == nil || !*waited)
	if wait {
		if waited != nil {
			*waited = true
		}
		p.publicationStats.wait.Add(1)
		timer := time.NewTimer(partitionPublicationLimit)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			p.publicationStats.canceled.Add(1)
			return nil
		case <-timer.C:
			p.publicationStats.timeout.Add(1)
			return nil
		case <-pub.done:
		}
		if ctx.Err() != nil {
			p.publicationStats.canceled.Add(1)
			return nil
		}
	}
	// Publication may have completed between the two atomic loads.
	view, _, failure := p.observeView(maxAge)
	if failure != nil {
		failure.Add(1)
	} else if wait {
		p.publicationStats.resumed.Add(1)
	}
	return view
}

func (p *PartitionLearner) checkConsistency(consistency string) error {
	if consistency != "" && consistency != "local" {
		return serviceError(400, "partition learner requires local consistency")
	}
	return nil
}

func pinnedLocalRead[T any](ctx context.Context, p *PartitionLearner, maxAge time.Duration, read func() (T, uint64, error)) (T, uint64, error) {
	var slot uint64
	v, err := runWithSlotPin(ctx, p, maxAge, func(pin *slotPin) (T, error) {
		value, s, err := read()
		if err == nil {
			err = pin.check(s)
		}
		slot = s
		return value, err
	})
	if err != nil {
		var zero T
		return zero, 0, err
	}
	return v, slot, nil
}

func (p *PartitionLearner) pinnedCatalog(ctx context.Context, kind, consistency string) (*ProjectedHTTPCatalog, uint64, error) {
	if err := p.checkConsistency(consistency); err != nil {
		return nil, 0, err
	}
	return pinnedLocalRead(ctx, p, 0, func() (*ProjectedHTTPCatalog, uint64, error) { return p.getActiveCatalog(ctx, kind, "local") })
}

func (v *installedPartitionRevision) matches(other *installedPartitionRevision) bool {
	return other != nil && v.slot == other.slot && v.revision == other.revision && v.source == other.source
}
