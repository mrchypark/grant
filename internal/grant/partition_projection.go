package grant

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/mrchypark/rhiza"
)

// An empty provider denotes discovery (all active providers, or one org).
// Discovery never supersedes explicit work, which may include deactivations.
type projectionKey struct {
	provider, org string
}

type projectionJob struct {
	trace    *authTrace // Attribute coalesced work once; never retain the request context.
	key      projectionKey
	done     chan struct{}
	children []*projectionJob // published by closing done
	ready    time.Time
	backoff  time.Duration
}

type partitionDirtyTracker struct {
	mu                  sync.Mutex
	pending             map[projectionKey]*projectionJob
	queue               []*projectionJob
	reconciling, closed bool
	ctx                 context.Context
	cancel              context.CancelFunc
	wake                chan struct{}
	wg                  sync.WaitGroup
	run                 func(context.Context, projectionKey) ([]string, error)
	// Manual refreshes must not overlap the worker for the same provider.
	writers map[string]chan struct{}
}

func newPartitionTracker(run func(context.Context, projectionKey) ([]string, error)) *partitionDirtyTracker {
	ctx, cancel := context.WithCancel(context.Background())
	return &partitionDirtyTracker{
		ctx: ctx, cancel: cancel, run: run, wake: make(chan struct{}, 1),
		pending: make(map[projectionKey]*projectionJob),
		writers: make(map[string]chan struct{}),
	}
}

func (s *Store) dirtyTrackerFor() *partitionDirtyTracker {
	s.dirtyInitOnce.Do(func() {
		s.dirtyTracker = newPartitionTracker(func(ctx context.Context, key projectionKey) ([]string, error) {
			if key.provider == "" {
				return s.projectionProviders(ctx, key.org)
			}
			_, err := s.RefreshProviderAuthzProjection(ctx, key.provider)
			return nil, err
		})
	})
	return s.dirtyTracker
}

func (s *Store) stopPartitionReconciler() {
	if s != nil {
		s.dirtyTrackerFor().stop()
	}
}

func (t *partitionDirtyTracker) stop() {
	t.mu.Lock()
	t.closed = true
	t.cancel()
	t.mu.Unlock()
	t.wg.Wait()
}

func (s *Store) markPartitionDirty(providerID string, all bool) {
	if all {
		providerID = ""
	} else if providerID == "" {
		return
	}
	s.dirtyTrackerFor().enqueue(projectionKey{provider: providerID}, nil)
}

func (t *partitionDirtyTracker) enqueue(key projectionKey, trace *authTrace) *projectionJob {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	job := t.addLocked(key, trace)
	// A new mutation need not wait for an old retry timer.
	job.ready = time.Time{}
	if !t.reconciling {
		t.reconciling = true
		t.wg.Add(1)
		go t.reconcile()
	} else {
		select {
		case t.wake <- struct{}{}:
		default:
		}
	}
	return job
}

func (t *partitionDirtyTracker) addLocked(key projectionKey, trace *authTrace) *projectionJob {
	if j := t.pending[key]; j != nil {
		if j.trace == nil {
			j.trace = trace
		}
		return j
	}
	j := &projectionJob{key: key, trace: trace, done: make(chan struct{})}
	t.pending[key] = j
	t.queue = append(t.queue, j)
	return j
}

// Remove before running: marks during a refresh share one follow-up at the
// tail, never the in-flight attempt. Delayed failures don't block ready work.
func (t *partitionDirtyTracker) nextLocked(now time.Time) (*projectionJob, time.Duration) {
	var wait time.Duration
	for i, j := range t.queue {
		if d := j.ready.Sub(now); d > 0 {
			if wait == 0 || d < wait {
				wait = d
			}
			continue
		}
		delete(t.pending, j.key)
		if i == 0 {
			t.queue[0] = nil
			t.queue = t.queue[1:]
		} else {
			copy(t.queue[i:], t.queue[i+1:])
			t.queue[len(t.queue)-1] = nil
			t.queue = t.queue[:len(t.queue)-1]
		}
		return j, 0
	}
	return nil, wait
}

func (t *partitionDirtyTracker) reconcile() {
	defer t.wg.Done()
	for {
		t.mu.Lock()
		if t.closed || len(t.queue) == 0 {
			t.reconciling = false
			t.mu.Unlock()
			return
		}
		j, wait := t.nextLocked(time.Now())
		t.mu.Unlock()
		if j == nil {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-t.wake:
			case <-t.ctx.Done():
			}
			timer.Stop()
			continue
		}
		ctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
		if j.trace != nil {
			ctx = context.WithValue(ctx, authTraceKey{}, j.trace)
		}
		ids, err := t.run(ctx, j.key)
		cancel()
		t.mu.Lock()
		if !t.closed {
			if err != nil {
				if t.pending[j.key] == nil {
					retry := t.addLocked(j.key, nil)
					retry.backoff = min(5*time.Second, max(200*time.Millisecond, 2*j.backoff))
					retry.ready = time.Now().Add(retry.backoff)
				}
			} else {
				for _, id := range ids {
					child := t.addLocked(projectionKey{provider: id}, j.trace)
					child.ready = time.Time{}
					j.children = append(j.children, child)
				}
			}
		}
		close(j.done)
		t.mu.Unlock()
		if err != nil && t.ctx.Err() == nil {
			slog.Warn("partition projection reconcile failed; retrying", "provider", j.key.provider, "org", j.key.org, "error", err)
		}
	}
}

// Preserve synchronous first-attempt notification within the caller's wait
// budget. Expiry does not cancel a committed mutation's queued work.
func (t *partitionDirtyTracker) notify(caller context.Context, key projectionKey, budget time.Duration) {
	trace, _ := caller.Value(authTraceKey{}).(*authTrace)
	j := t.enqueue(key, trace)
	if j == nil {
		return
	}
	ctx, cancel := context.WithTimeout(t.ctx, budget)
	defer cancel()
	select {
	case <-ctx.Done():
		return
	case <-j.done:
	}
	for _, child := range j.children {
		select {
		case <-ctx.Done():
			return
		case <-child.done:
		}
	}
}

func (t *partitionDirtyTracker) lockWriter(ctx context.Context, id string) (func(), error) {
	for {
		t.mu.Lock()
		active := t.writers[id]
		if active == nil {
			done := make(chan struct{})
			t.writers[id] = done
			t.mu.Unlock()
			return func() {
				t.mu.Lock()
				delete(t.writers, id)
				close(done)
				t.mu.Unlock()
			}, nil
		}
		t.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-active:
		}
	}
}

// RefreshProviderAuthzProjection atomically rebuilds the CQRS
// provider_authz_projection rows for one provider inside a single SQL
// transaction using server-side INSERT ... SELECT statements. This avoids
// read-modify-write races (TOCTOU) and keeps the replicated command payload
// constant-sized regardless of how many rows belong to providerID.
func (s *Store) RefreshProviderAuthzProjection(ctx context.Context, providerID string) (int, error) {
	if s == nil || !s.hasLocalDB() {
		return 0, fmt.Errorf("local Rhiza voter required to refresh partition projection")
	}
	if providerID == "" {
		return 0, fmt.Errorf("provider ID is required")
	}
	unlock, err := s.dirtyTrackerFor().lockWriter(ctx, providerID)
	if err != nil {
		return 0, err
	}
	defer unlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	stmts := []Statement{
		{
			SQL:  "DELETE FROM provider_authz_projection WHERE partition_id=?",
			Args: []any{providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, subject_type, allow, payload_json)
				SELECT id, 'provider:' || id, 'provider_status', 'normalized_v2',
					CASE WHEN active != 0 THEN 1 ELSE 0 END,
					json_object('name', name, 'refreshedAt', ?, 'revision', ?)
				FROM service_providers
				WHERE id=?`,
			Args: []any{now, requestID(), providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, action_id, allow, payload_json)
				SELECT provider_id, 'action:' || id, 'action', id, 1,
					json_object(
						'code', code,
						'name', name,
						'riskLevel', risk_level,
						'grantable', CASE WHEN grantable_to_applications != 0 THEN json('true') ELSE json('false') END
					)
				FROM actions
				WHERE provider_id=?`,
			Args: []any{providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, subject_id, allow, payload_json)
				SELECT ?, 'ident:' || ui.external_user_id, 'user_identity', ui.external_user_id,
					CASE WHEN u.active != 0 THEN 1 ELSE 0 END,
					json_object('userId', u.id, 'active', CASE WHEN u.active != 0 THEN json('true') ELSE json('false') END)
				FROM user_identities ui
				JOIN users u ON u.id = ui.user_id
				WHERE ui.provider = 'jwks' AND ui.issuer = '' AND ui.collection_id = ''
				  AND ui.user_id IN (
				    SELECT DISTINCT om.user_id
				    FROM organization_memberships om
				    JOIN role_bindings rb ON rb.subject_organization_id = om.organization_id
				    WHERE rb.provider_id = ? AND rb.state = 'active'
				  )`,
			Args: []any{providerID, providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, organization_id, allow)
				SELECT ?, 'org:' || id, 'org_status', id,
					CASE WHEN inactivated_at IS NULL THEN 1 ELSE 0 END
				FROM organizations
				WHERE id IN (
				  SELECT DISTINCT subject_organization_id
				  FROM role_bindings
				  WHERE provider_id = ? AND state = 'active'
				)`,
			Args: []any{providerID, providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, organization_id, subject_id, allow, payload_json)
				SELECT ?, 'member:' || om.organization_id || ':' || om.user_id, 'org_membership',
					om.organization_id, om.user_id,
					CASE WHEN om.status = 'active' AND u.active != 0 AND o.inactivated_at IS NULL THEN 1 ELSE 0 END,
					json_object('membershipRole', om.membership_role)
				FROM organization_memberships om
				JOIN users u ON u.id = om.user_id
				JOIN organizations o ON o.id = om.organization_id
				WHERE om.organization_id IN (
				  SELECT DISTINCT subject_organization_id
				  FROM role_bindings
				  WHERE provider_id = ? AND state = 'active'
				)`,
			Args: []any{providerID, providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, organization_id, subject_type, subject_id, allow)
				SELECT ?, 'gmember:' || g.organization_id || ':' || gm.group_id || ':' || om.user_id, 'group_membership',
					g.organization_id, gm.group_id, om.user_id, 1
				FROM group_memberships gm
				JOIN groups g ON g.id = gm.group_id
				JOIN organization_memberships om ON om.id = gm.organization_membership_id AND om.organization_id = g.organization_id
				JOIN users u ON u.id = om.user_id
				JOIN organizations o ON o.id = g.organization_id
				WHERE om.status = 'active' AND u.active != 0 AND o.inactivated_at IS NULL
				  AND g.organization_id IN (
				    SELECT DISTINCT subject_organization_id
				    FROM role_bindings
				    WHERE provider_id = ? AND state = 'active'
				  )`,
			Args: []any{providerID, providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, organization_id, subject_type, subject_id, application_id, resource_type, resource_id, allow, valid_from, valid_until, payload_json)
				SELECT rb.provider_id,
					'binding:' || rb.id,
					'role_binding',
					rb.subject_organization_id,
					rb.subject_type,
					rb.subject_id,
					rb.role_id,
					rb.resource_type,
					rb.resource_id,
					1,
					ag.starts_at,
					ag.ends_at,
					json_object('roleId', rb.role_id, 'bindingId', rb.id, 'agreementId', COALESCE(rb.agreement_id, ''))
				FROM role_bindings rb
				LEFT JOIN organizations o ON o.id = rb.subject_organization_id
				LEFT JOIN users u ON rb.subject_type = 'user' AND u.id = rb.subject_id
				LEFT JOIN organization_memberships om
				  ON rb.subject_type = 'user' AND om.organization_id = rb.subject_organization_id AND om.user_id = rb.subject_id
				LEFT JOIN agreements ag ON ag.id = rb.agreement_id
				WHERE rb.provider_id = ?
				  AND rb.state = 'active'
				  AND (rb.subject_organization_id = '' OR (o.id IS NOT NULL AND o.inactivated_at IS NULL))
				  AND (rb.subject_type != 'user' OR (u.active = 1 AND (rb.subject_organization_id = '' OR om.status = 'active')))
				  AND (rb.agreement_id IS NULL OR rb.agreement_id = '' OR ag.status = 'active')`,
			Args: []any{providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, application_id, action_id, allow)
				SELECT a.provider_id, 'role_action:' || json_array(ra.role_id, ra.action_id),
					'role_action', ra.role_id, ra.action_id, 1
				FROM role_actions ra
				JOIN actions a ON a.id = ra.action_id
				WHERE a.provider_id = ?
				  AND ra.role_id IN (
				    SELECT application_id FROM provider_authz_projection
				    WHERE partition_id = ? AND entry_kind = 'role_binding'
				  )`,
			Args: []any{providerID, providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, allow, payload_json)
				SELECT a.provider_id, 'http_cap_active:' || a.provider_id, 'http_capability_active', 1,
					json_object(
						'generation', a.generation,
						'catalogDigest', a.catalog_digest,
						'activatedAt', a.activated_at,
						'canonicalJson', s.canonical_json
					)
				FROM provider_http_capability_active a
				JOIN provider_http_capability_sets s
				  ON s.provider_id = a.provider_id
				 AND s.generation = a.generation
				 AND s.catalog_digest = a.catalog_digest
				WHERE a.provider_id = ?`,
			Args: []any{providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, allow, payload_json)
				SELECT a.provider_id, 'grpc_cap_active:' || a.provider_id, 'grpc_capability_active', 1,
					json_object(
						'generation', a.generation,
						'catalogDigest', a.catalog_digest,
						'activatedAt', a.activated_at,
						'canonicalJson', s.canonical_json
					)
				FROM provider_grpc_capability_active a
				JOIN provider_grpc_capability_sets s
				  ON s.provider_id = a.provider_id
				 AND s.generation = a.generation
				 AND s.catalog_digest = a.catalog_digest
				WHERE a.provider_id = ?`,
			Args: []any{providerID},
		},
		{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, subject_type, subject_id, allow, valid_until, payload_json)
				SELECT provider_id, 'pep:' || pep_client_id, 'pep_client', 'service', pep_client_id,
					CASE WHEN lifecycle = 'active' THEN 1 ELSE 0 END,
					valid_until,
					json_object(
						'pepClientId', pep_client_id,
						'authorizationMode', authorization_mode,
						'lifecycle', lifecycle,
						'policyRevision', policy_revision
					)
				FROM provider_pep_clients
				WHERE provider_id = ?`,
			Args: []any{providerID},
		},
	}
	res, err := s.Execute(rhiza.WithAsyncWrite(ctx), requestID(), stmts...)
	if err != nil {
		return 0, fmt.Errorf("commit provider authz projection: %w", err)
	}
	raw, err := s.QueryRaw(ctx, ReadLocal, "SELECT COUNT(*) AS cnt FROM provider_authz_projection WHERE partition_id=?", providerID)
	if err != nil {
		return 0, fmt.Errorf("count committed provider authz projection: %w", err)
	}
	if len(raw.Rows) == 0 || len(raw.Rows[0]) == 0 {
		return 0, fmt.Errorf("count committed provider authz projection returned no rows")
	}
	slot := res.Slot
	if raw.AppliedSlot > slot {
		slot = raw.AppliedSlot
	}
	s.notifyFeedHint(providerID, slot)
	count, _ := raw.Rows[0][0].(int64)
	return int(count), nil
}

func (s *Store) projectionProviders(ctx context.Context, orgID string) ([]string, error) {
	if s == nil || !s.hasLocalDB() {
		return nil, fmt.Errorf("local Rhiza voter required to refresh partition projections")
	}
	query := "SELECT id FROM service_providers WHERE active=1 ORDER BY id"
	var args []any
	if orgID != "" {
		query = `SELECT DISTINCT rb.provider_id AS id
		FROM role_bindings rb
		JOIN service_providers p ON p.id = rb.provider_id AND p.active = 1
		WHERE rb.subject_organization_id = ? AND rb.state = 'active'
		ORDER BY rb.provider_id`
		args = []any{orgID}
	}
	rows, err := s.Query(ctx, ReadStrong, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list active providers for projection refresh: %w", err)
	}
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		if id := rowString(row, "id"); id != "" {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// RefreshAllActiveProviderAuthzProjections rebuilds every active provider.
func (s *Store) RefreshAllActiveProviderAuthzProjections(ctx context.Context) (int, error) {
	return s.RefreshProvidersForOrganization(ctx, "")
}

// RefreshProvidersForOrganization limits refresh to active role bindings
// when orgID is set. Explicit administrative calls honor caller cancellation.
func (s *Store) RefreshProvidersForOrganization(ctx context.Context, orgID string) (int, error) {
	ids, err := s.projectionProviders(ctx, orgID)
	if err != nil {
		return 0, err
	}
	total := 0
	var errs []error
	for _, pid := range ids {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		n, err := s.RefreshProviderAuthzProjection(pctx, pid)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("refresh projection for provider %s: %w", pid, err))
			continue
		}
		total += n
	}
	return total, errors.Join(errs...)
}

func (s *Service) notifyOrgPartitionsRefresh(ctx context.Context, orgID string) {
	if s != nil && s.store != nil && s.store.hasLocalDB() {
		s.store.dirtyTrackerFor().notify(ctx, projectionKey{org: orgID}, 10*time.Second)
	}
}

func (s *Service) notifyPartitionRefresh(ctx context.Context, providerID string) {
	if s != nil && s.store != nil && s.store.hasLocalDB() && providerID != "" {
		s.store.dirtyTrackerFor().notify(ctx, projectionKey{provider: providerID}, 5*time.Second)
	}
}

func (s *Service) notifyAllPartitionsRefresh(ctx context.Context) {
	s.notifyOrgPartitionsRefresh(ctx, "")
}
