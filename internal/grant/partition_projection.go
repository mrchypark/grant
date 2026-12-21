package grant

import (
	"context"
	"fmt"
	"time"
)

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
				(partition_id, entry_key, entry_kind, allow, payload_json)
				SELECT id, 'provider:' || id, 'provider_status',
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
				(partition_id, entry_key, entry_kind, organization_id, subject_type, subject_id, action_id, resource_type, resource_id, allow, payload_json)
				SELECT rb.provider_id,
					'grant:' || rb.id || ':' || ra.action_id,
					'role_grant',
					rb.subject_organization_id,
					rb.subject_type,
					rb.subject_id,
					ra.action_id,
					rb.resource_type,
					rb.resource_id,
					1,
					json_object('roleId', rb.role_id, 'bindingId', rb.id)
				FROM role_bindings rb
				JOIN role_actions ra ON ra.role_id = rb.role_id
				JOIN actions a ON a.id = ra.action_id AND a.provider_id = rb.provider_id
				LEFT JOIN organizations o ON o.id = rb.subject_organization_id
				LEFT JOIN users u ON rb.subject_type = 'user' AND u.id = rb.subject_id
				LEFT JOIN organization_memberships om
				  ON rb.subject_type = 'user' AND om.organization_id = rb.subject_organization_id AND om.user_id = rb.subject_id
				WHERE rb.provider_id = ?
				  AND rb.state = 'active'
				  AND (rb.subject_organization_id = '' OR (o.id IS NOT NULL AND o.inactivated_at IS NULL))
				  AND (rb.subject_type != 'user' OR (u.active = 1 AND (rb.subject_organization_id = '' OR om.status = 'active')))`,
			Args: []any{providerID},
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
	if err := s.Transaction(ctx, stmts); err != nil {
		return 0, fmt.Errorf("commit provider authz projection: %w", err)
	}
	rows, err := s.Query(ctx, ReadStrong, "SELECT COUNT(*) AS cnt FROM provider_authz_projection WHERE partition_id=?", providerID)
	if err != nil {
		return 0, fmt.Errorf("count committed provider authz projection: %w", err)
	}
	if len(rows) == 0 {
		return 0, fmt.Errorf("count committed provider authz projection returned no rows")
	}
	return int(rowInt(rows[0], "cnt")), nil
}
