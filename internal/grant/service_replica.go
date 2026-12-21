package grant

import (
	"context"
	"time"

	"github.com/mrchypark/rhiza"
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
	if !s.store.hasLocalDB() {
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
	var zero T
	if !s.store.hasLocalDB() {
		return zero, serviceError(503, "unavailable: local voter required for fenced authorization read")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	result, err := s.store.dbQuery(ctx, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return zero, serviceError(503, "unavailable: HTTP capability quorum fence failed")
	}
	return readAtFence(ctx, s, result.AppliedSlot, read)
}

func localReplicaRead[T any](ctx context.Context, _ *Service, read func(context.Context) (T, error)) (T, error) {
	return read(ctx)
}

func readAtFence[T any](ctx context.Context, s *Service, fence uint64, read func(context.Context) (T, error)) (T, error) {
	var zero T
	for attempt := 0; attempt < 3; attempt++ {
		scope := &replicaRead{fence: fence}
		readCtx := context.WithValue(ctx, replicaReadKey{}, scope)
		result, err := read(readCtx)
		if scope.changed {
			continue
		}
		return result, err
	}
	return zero, serviceError(503, "unavailable: snapshot changed during decision")
}
