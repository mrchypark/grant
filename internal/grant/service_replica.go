package grant

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"github.com/mrchypark/rhiza"
	"io"
	"log/slog"
	"net/http"
	"time"
)

type replicaReadKey struct{}
type replicaIdentityKey struct{}
type replicaRead struct {
	fence, slot     uint64
	pinned, changed bool
}

func readScope(ctx context.Context) *replicaRead {
	v, _ := ctx.Value(replicaReadKey{}).(*replicaRead)
	return v
}

// Only unversioned application policy retains the legacy remote read contract.
func capabilityPolicyRead[T any](ctx context.Context, s *Service, provider string, wireVersion uint64, read func(context.Context) (T, error)) (T, error) {
	var zero T
	if s.store.db == nil && s.cfg.Database.LocalNodeRole != "learner" {
		// Preserve legacy remote application reads without claiming a fenced snapshot.
		pep, err := s.configuredPEP(ctx, provider)
		if err != nil {
			return zero, err
		}
		if wireVersion != 0 {
			return zero, serviceError(503, "unavailable: versioned decisions require local fenced authority")
		}
		result, err := read(ctx)
		if err != nil {
			return zero, err
		}
		current, err := s.configuredPEP(ctx, provider)
		if err != nil {
			return zero, err
		}
		if current.PolicyRevision != pep.PolicyRevision {
			return zero, serviceError(403, "forbidden: PEP policy changed")
		}
		return result, nil
	}
	return capabilityAuthorizationRead(ctx, s, read)
}

// The caller validates external identity once before entering this local budget
// and retains it in replicaIdentityKey for all local retries.
func capabilityAuthorizationRead[T any](ctx context.Context, s *Service, read func(context.Context) (T, error)) (T, error) {
	if s.cfg.Database.ReferenceSQL != nil {
		return referenceAuthorizationRead(ctx, s, read)
	}
	var zero T
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var fence uint64
	var err error
	if s.cfg.Database.LocalNodeRole == "learner" {
		fence, err = s.store.readFence(ctx)
	} else if s.store.db == nil {
		err = fmt.Errorf("voter required")
	} else {
		result, e := s.store.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
		fence, err = result.AppliedSlot, e
	}
	if err != nil {
		return zero, serviceError(503, "unavailable: HTTP capability quorum fence failed")
	}
	return readAtFence(ctx, s, fence, read)
}

// Every successful response is read from one applied snapshot at or beyond a
// quorum fence obtained after this request started. A local-ready bit is not a fence.
func localReplicaRead[T any](ctx context.Context, s *Service, read func(context.Context) (T, error)) (T, error) {
	if s.cfg.Database.ReferenceSQL != nil {
		return referenceAuthorizationRead(ctx, s, read)
	}
	var zero T
	if s.cfg.Database.LocalNodeRole != "learner" || readScope(ctx) != nil {
		return read(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	fence, e := s.store.readFence(ctx)
	if e != nil {
		return zero, serviceError(503, "unavailable: replica quorum fence failed")
	}
	return readAtFence(ctx, s, fence, read)
}
func readAtFence[T any](ctx context.Context, s *Service, fence uint64, read func(context.Context) (T, error)) (T, error) {
	var zero T
	for attempt := 0; attempt < 3; attempt++ {
		if s.store.replica != nil {
			if e := s.store.catchUpFence(ctx, fence); e != nil {
				st := s.store.replica.Status()
				slog.Warn("learner catch-up failed", "fence", fence, "applied_slot", st.AppliedSlot, "source_tip", st.SourceTip, "source", st.Source, "last_error", st.LastError, "error", e)
				return zero, serviceError(503, "unavailable: replica has not reached quorum fence")
			}
		}
		scope := &replicaRead{fence: fence}
		readCtx := context.WithValue(ctx, replicaReadKey{}, scope)
		result, e := read(readCtx)
		if scope.changed {
			continue
		}
		return result, e
	}
	return zero, serviceError(503, "unavailable: replica snapshot changed during decision")
}
func (s *Store) catchUpFence(ctx context.Context, fence uint64) error {
	if s.replica == nil {
		return fmt.Errorf("read replica required")
	}
	for {
		if s.replica.Status().AppliedSlot >= fence {
			return nil
		}
		if e := s.syncReplica(ctx, s.replica.Sync); e != nil {
			if s.replica.Status().AppliedSlot >= fence {
				return nil
			}
			return e
		}
		if s.replica.Status().AppliedSlot >= fence {
			return nil
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// syncReplica coalesces concurrent replica.Sync calls and lets waiters exit
// immediately on ctx cancellation instead of blocking on rhiza's un-cancellable syncMu.
func (s *Store) syncReplica(ctx context.Context, syncFn func(context.Context) error) error {
	s.syncMu.Lock()
	call := s.syncCall
	if call == nil {
		call = &replicaSyncCall{done: make(chan struct{})}
		s.syncCall = call
		s.syncMu.Unlock()
		go func() {
			syncCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			call.err = syncFn(syncCtx)
			s.syncMu.Lock()
			if s.syncCall == call {
				s.syncCall = nil
			}
			s.syncMu.Unlock()
			close(call.done)
		}()
	} else {
		s.syncMu.Unlock()
	}
	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Store) readFence(ctx context.Context) (uint64, error) {
	if len(s.cfg.Database.ReadFenceKey) < 32 || len(s.cfg.Database.RemoteNodes) == 0 {
		return 0, fmt.Errorf("replica fence transport is not configured")
	}
	client := s.readFenceClient()
	nodes := s.cfg.Database.RemoteNodes
	start := int(s.lastFenceNode.Load() % uint64(len(nodes)))
	var lastErr error
	for offset := range nodes {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		idx := (start + offset) % len(nodes)
		attemptCtx, cancel := context.WithTimeout(ctx, time.Second)
		slot, err := s.fetchReadFence(attemptCtx, client, nodes[idx])
		cancel()
		if err == nil {
			s.lastFenceNode.Store(uint64(idx))
			return slot, nil
		}
		lastErr = err
	}
	return 0, lastErr
}

func (s *Store) fetchReadFence(ctx context.Context, client *http.Client, base string) (uint64, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, base+"/read-fence", nil)
	if e != nil {
		return 0, e
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.Database.ReadFenceKey)
	res, e := client.Do(req)
	if e != nil {
		return 0, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return 0, fmt.Errorf("fence unavailable")
	}
	d := json.NewDecoder(http.MaxBytesReader(nil, res.Body, 1024))
	start, e := d.Token()
	if e != nil || start != json.Delim('{') {
		return 0, fmt.Errorf("invalid fence response")
	}
	name, e := d.Token()
	if e != nil || name != "appliedSlot" {
		return 0, fmt.Errorf("missing fence slot")
	}
	var slot *uint64
	if e = d.Decode(&slot); e != nil || slot == nil {
		return 0, fmt.Errorf("invalid fence slot")
	}
	end, e := d.Token()
	if e != nil || end != json.Delim('}') {
		return 0, fmt.Errorf("unexpected fence response field")
	}
	if _, e = d.Token(); e != io.EOF {
		return 0, fmt.Errorf("trailing fence response data")
	}
	return *slot, nil
}
func (s *Store) serveReadFence(w http.ResponseWriter, r *http.Request) {
	key := s.cfg.Database.ReadFenceKey
	if len(key) < 32 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) != 1 {
		http.Error(w, "unauthorized", 401)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	if s.db == nil {
		http.Error(w, "voter required", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	result, e := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
	if e != nil {
		http.Error(w, "quorum unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		AppliedSlot uint64 `json:"appliedSlot"`
	}{result.AppliedSlot})
}
