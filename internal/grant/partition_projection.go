package grant

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// RefreshProviderAuthzProjection atomically rebuilds the CQRS
// provider_authz_projection rows for one provider inside a single SQL
// transaction. Only active providers, active organizations, active users and
// memberships (for user bindings), active HTTP capability catalogs, and PEP
// client records belonging to providerID are written under
// partition_id = providerID.
func (s *Store) RefreshProviderAuthzProjection(ctx context.Context, providerID string) (int, error) {
	if s == nil || !s.hasLocalDB() {
		return 0, fmt.Errorf("local Rhiza voter required to refresh partition projection")
	}
	if providerID == "" {
		return 0, fmt.Errorf("provider ID is required")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	providers, err := s.Query(ctx, ReadStrong, "SELECT id, name, active FROM service_providers WHERE id=?", providerID)
	if err != nil {
		return 0, fmt.Errorf("read service provider for projection: %w", err)
	}
	actions, err := s.Query(ctx, ReadStrong, "SELECT id, code, name, risk_level, grantable_to_applications FROM actions WHERE provider_id=? ORDER BY id", providerID)
	if err != nil {
		return 0, fmt.Errorf("read actions for projection: %w", err)
	}
	grants, err := s.Query(ctx, ReadStrong, `
		SELECT rb.id AS binding_id, rb.subject_organization_id, rb.subject_type, rb.subject_id,
		       ra.action_id, rb.resource_type, rb.resource_id, rb.role_id, rb.state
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
		  AND (rb.subject_type != 'user' OR (u.active = 1 AND (rb.subject_organization_id = '' OR om.status = 'active')))
		ORDER BY rb.id, ra.action_id
	`, providerID)
	if err != nil {
		return 0, fmt.Errorf("read role grants for projection: %w", err)
	}
	catalogs, err := s.Query(ctx, ReadStrong, `
		SELECT a.generation, a.catalog_digest, a.activated_at, s.canonical_json
		FROM provider_http_capability_active a
		JOIN provider_http_capability_sets s
		  ON s.provider_id = a.provider_id
		 AND s.generation = a.generation
		 AND s.catalog_digest = a.catalog_digest
		WHERE a.provider_id = ?
	`, providerID)
	if err != nil {
		return 0, fmt.Errorf("read active HTTP capability catalog for projection: %w", err)
	}
	peps, err := s.Query(ctx, ReadStrong, `
		SELECT pep_client_id, authorization_mode, lifecycle, valid_until, policy_revision
		FROM provider_pep_clients
		WHERE provider_id = ?
		ORDER BY pep_client_id
	`, providerID)
	if err != nil {
		return 0, fmt.Errorf("read PEP clients for projection: %w", err)
	}

	stmts := make([]Statement, 0, 1+len(providers)+len(actions)+len(grants)+len(catalogs)+len(peps))
	stmts = append(stmts, Statement{
		SQL:  "DELETE FROM provider_authz_projection WHERE partition_id=?",
		Args: []any{providerID},
	})
	for _, p := range providers {
		payload, err := json.Marshal(map[string]any{"name": rowString(p, "name"), "refreshedAt": now})
		if err != nil {
			return 0, fmt.Errorf("marshal provider status: %w", err)
		}
		allow := int64(0)
		if rowInt(p, "active") != 0 {
			allow = 1
		}
		stmts = append(stmts, Statement{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, allow, payload_json)
				VALUES (?, ?, 'provider_status', ?, ?)`,
			Args: []any{providerID, "provider:" + providerID, allow, string(payload)},
		})
	}
	for _, a := range actions {
		aid := rowString(a, "id")
		payload, err := json.Marshal(map[string]any{
			"code":      rowString(a, "code"),
			"name":      rowString(a, "name"),
			"riskLevel": rowString(a, "risk_level"),
			"grantable": rowInt(a, "grantable_to_applications") != 0,
		})
		if err != nil {
			return 0, fmt.Errorf("marshal action projection: %w", err)
		}
		stmts = append(stmts, Statement{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, action_id, allow, payload_json)
				VALUES (?, ?, 'action', ?, 1, ?)`,
			Args: []any{providerID, "action:" + aid, aid, string(payload)},
		})
	}
	for _, g := range grants {
		bid := rowString(g, "binding_id")
		aid := rowString(g, "action_id")
		payload, err := json.Marshal(map[string]any{"roleId": rowString(g, "role_id"), "bindingId": bid})
		if err != nil {
			return 0, fmt.Errorf("marshal role grant projection: %w", err)
		}
		stmts = append(stmts, Statement{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, organization_id, subject_type, subject_id, action_id, resource_type, resource_id, allow, payload_json)
				VALUES (?, ?, 'role_grant', ?, ?, ?, ?, ?, ?, 1, ?)`,
			Args: []any{
				providerID,
				"grant:" + bid + ":" + aid,
				rowString(g, "subject_organization_id"),
				rowString(g, "subject_type"),
				rowString(g, "subject_id"),
				aid,
				rowString(g, "resource_type"),
				rowString(g, "resource_id"),
				string(payload),
			},
		})
	}
	for _, c := range catalogs {
		payload, err := json.Marshal(map[string]any{
			"generation":    rowInt(c, "generation"),
			"catalogDigest": rowString(c, "catalog_digest"),
			"activatedAt":   rowString(c, "activated_at"),
			"canonicalJson": rowString(c, "canonical_json"),
		})
		if err != nil {
			return 0, fmt.Errorf("marshal HTTP capability catalog projection: %w", err)
		}
		stmts = append(stmts, Statement{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, allow, payload_json)
				VALUES (?, ?, 'http_capability_active', 1, ?)`,
			Args: []any{providerID, "http_cap_active:" + providerID, string(payload)},
		})
	}
	for _, p := range peps {
		pepID := rowString(p, "pep_client_id")
		allow := int64(0)
		if rowString(p, "lifecycle") == "active" {
			allow = 1
		}
		payload, err := json.Marshal(map[string]any{
			"pepClientId":       pepID,
			"authorizationMode": rowString(p, "authorization_mode"),
			"lifecycle":         rowString(p, "lifecycle"),
			"policyRevision":    rowInt(p, "policy_revision"),
		})
		if err != nil {
			return 0, fmt.Errorf("marshal PEP client projection: %w", err)
		}
		stmts = append(stmts, Statement{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, subject_type, subject_id, allow, valid_until, payload_json)
				VALUES (?, ?, 'pep_client', 'service', ?, ?, ?, ?)`,
			Args: []any{providerID, "pep:" + pepID, pepID, allow, p["valid_until"], string(payload)},
		})
	}
	if err := s.Transaction(ctx, stmts); err != nil {
		return 0, fmt.Errorf("commit provider authz projection: %w", err)
	}
	return len(stmts) - 1, nil
}
