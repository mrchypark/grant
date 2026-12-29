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

type partitionDirtyTracker struct {
	mu          sync.Mutex
	allDirty    bool
	providers   map[string]bool
	reconciling bool
	closed      bool
	stopCh      chan struct{}
	stopOnce    sync.Once
	wg          sync.WaitGroup
}

func (s *Store) dirtyTrackerFor() *partitionDirtyTracker {
	s.dirtyInitOnce.Do(func() {
		s.dirtyTracker = &partitionDirtyTracker{
			providers: make(map[string]bool),
			stopCh:    make(chan struct{}),
		}
	})
	return s.dirtyTracker
}

func (s *Store) stopPartitionReconciler() {
	if s == nil {
		return
	}
	// Publish shutdown even when the first dirty notification arrives later.
	t := s.dirtyTrackerFor()
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	t.stopOnce.Do(func() { close(t.stopCh) })
	t.wg.Wait()
}

func (s *Store) markPartitionDirty(providerID string, all bool) {
	t := s.dirtyTrackerFor()
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	if all {
		t.allDirty = true
		clear(t.providers)
	} else if !t.allDirty && providerID != "" {
		t.providers[providerID] = true
	}
	start := !t.reconciling
	if start {
		t.reconciling = true
		t.wg.Add(1)
	}
	t.mu.Unlock()
	if start {
		go s.reconcileDirtyPartitions(t)
	}
}

func (s *Store) reconcileDirtyPartitions(t *partitionDirtyTracker) {
	defer t.wg.Done()
	backoff := 200 * time.Millisecond
	for {
		t.mu.Lock()
		if t.closed {
			t.reconciling = false
			t.mu.Unlock()
			return
		}
		all := t.allDirty
		var pids []string
		if !all {
			for pid := range t.providers {
				pids = append(pids, pid)
			}
		}
		if !all && len(pids) == 0 {
			t.reconciling = false
			t.mu.Unlock()
			return
		}
		t.allDirty = false
		clear(t.providers)
		t.mu.Unlock()

		var failed bool
		if all {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if _, err := s.RefreshAllActiveProviderAuthzProjections(ctx); err != nil {
				slog.Warn("partition projection reconcile (all) failed; retrying", "error", err)
				t.mu.Lock()
				if !t.closed {
					t.allDirty = true
				}
				t.mu.Unlock()
				failed = true
			}
			cancel()
		} else {
			for _, pid := range pids {
				select {
				case <-t.stopCh:
					t.mu.Lock()
					t.reconciling = false
					t.mu.Unlock()
					return
				default:
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if _, err := s.RefreshProviderAuthzProjection(ctx, pid); err != nil {
					slog.Warn("partition projection reconcile failed; retrying", "provider", pid, "error", err)
					t.mu.Lock()
					if !t.closed && !t.allDirty {
						t.providers[pid] = true
					}
					t.mu.Unlock()
					failed = true
				}
				cancel()
			}
		}
		if failed {
			timer := time.NewTimer(backoff)
			select {
			case <-t.stopCh:
				timer.Stop()
				t.mu.Lock()
				t.reconciling = false
				t.mu.Unlock()
				return
			case <-timer.C:
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
		} else {
			backoff = 200 * time.Millisecond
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
					json_object('name', name, 'refreshedAt', ?)
				FROM service_providers
				WHERE id=?`,
			Args: []any{now, providerID},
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

// RefreshAllActiveProviderAuthzProjections rebuilds provider_authz_projection
// for every active service provider. Used after global mutations (users,
// identities, organizations, memberships, agreements).
func (s *Store) RefreshAllActiveProviderAuthzProjections(ctx context.Context) (int, error) {
	if s == nil || !s.hasLocalDB() {
		return 0, fmt.Errorf("local Rhiza voter required to refresh partition projections")
	}
	rows, err := s.Query(ctx, ReadStrong, "SELECT id FROM service_providers WHERE active=1 ORDER BY id")
	if err != nil {
		return 0, fmt.Errorf("list active providers for projection refresh: %w", err)
	}
	total := 0
	var errs []error
	for _, r := range rows {
		pid := rowString(r, "id")
		if pid == "" {
			continue
		}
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

// RefreshProvidersForOrganization rebuilds provider_authz_projection only for
// active providers that have at least one active role_binding for orgID.
func (s *Store) RefreshProvidersForOrganization(ctx context.Context, orgID string) (int, error) {
	if s == nil || !s.hasLocalDB() {
		return 0, fmt.Errorf("local Rhiza voter required to refresh partition projections")
	}
	if orgID == "" {
		return s.RefreshAllActiveProviderAuthzProjections(ctx)
	}
	rows, err := s.Query(ctx, ReadStrong, `
		SELECT DISTINCT rb.provider_id AS id
		FROM role_bindings rb
		JOIN service_providers p ON p.id = rb.provider_id AND p.active = 1
		WHERE rb.subject_organization_id = ? AND rb.state = 'active'
		ORDER BY rb.provider_id`, orgID)
	if err != nil {
		return 0, fmt.Errorf("list providers for organization %s: %w", orgID, err)
	}
	total := 0
	var errs []error
	for _, r := range rows {
		pid := rowString(r, "id")
		if pid == "" {
			continue
		}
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

// notifyOrgPartitionsRefresh refreshes only the active providers that have
// active role bindings for orgID, falling back to dirty reconciliation on error.
func (s *Service) notifyOrgPartitionsRefresh(ctx context.Context, orgID string) {
	if s == nil || s.store == nil || !s.store.hasLocalDB() {
		return
	}
	if orgID == "" {
		s.notifyAllPartitionsRefresh(ctx)
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if _, err := s.store.RefreshProvidersForOrganization(rctx, orgID); err != nil {
		slog.Warn("automatic org partition projection refresh failed; queued for retry", "org", orgID, "error", err)
		s.store.markPartitionDirty("", true)
	}
}

// notifyPartitionRefresh refreshes one provider's projection using a detached
// timeout context so caller cancellation cannot drop a committed change. Any
// failure marks the provider dirty for automatic background reconciliation.
func (s *Service) notifyPartitionRefresh(ctx context.Context, providerID string) {
	if s == nil || s.store == nil || !s.store.hasLocalDB() || providerID == "" {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := s.store.RefreshProviderAuthzProjection(rctx, providerID); err != nil {
		slog.Warn("automatic partition projection refresh failed; queued for retry", "provider", providerID, "error", err)
		s.store.markPartitionDirty(providerID, false)
	}
}

// notifyAllPartitionsRefresh refreshes all active provider projections using a
// detached timeout context. Any failure marks all providers dirty for automatic
// background reconciliation.
func (s *Service) notifyAllPartitionsRefresh(ctx context.Context) {
	if s == nil || s.store == nil || !s.store.hasLocalDB() {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if _, err := s.store.RefreshAllActiveProviderAuthzProjections(rctx); err != nil {
		slog.Warn("automatic global partition projection refresh failed; queued for retry", "error", err)
		s.store.markPartitionDirty("", true)
	}
}
