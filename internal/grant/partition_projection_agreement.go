package grant

import "strings"

// Resolve affected providers inside the agreement transaction. A failed
// refresh can leave a projected grant after its source binding disappears.
// Only a full projection can initialize a partition.
func agreementProjectionStatements(id string, status AgreementStatus) []Statement {
	// Unconditional bindings encode the absence of an agreement as "".
	if strings.TrimSpace(id) == "" {
		return nil
	}
	const initialized = `SELECT partition_id FROM provider_authz_projection
		WHERE entry_kind='provider_status' AND subject_type='normalized_v2'
		  AND entry_key='provider:' || partition_id`
	// Both sides are indexed. A binding may have disappeared or changed
	// since its last projection, so neither side alone is authoritative.
	const keys = `SELECT partition_id,entry_key FROM provider_authz_projection
		WHERE entry_kind='role_binding' AND json_extract(payload_json,'$.agreementId')=?
		UNION
		SELECT provider_id,'binding:' || id FROM role_bindings WHERE agreement_id=? AND state='active'`
	const targets = `SELECT k.partition_id,k.entry_key FROM (` + keys + `) k
		JOIN provider_authz_projection ps ON ps.partition_id=k.partition_id
			AND ps.entry_key='provider:' || k.partition_id
		WHERE ps.entry_kind='provider_status' AND ps.subject_type='normalized_v2'`
	// Unary + keeps SQLite from preferring a whole kind/partition range
	// over exact composite primary keys. All key columns are non-null.
	stmts := []Statement{
		{
			SQL: `UPDATE provider_authz_projection
				SET payload_json=json_set(payload_json, '$.revision', ?)
				WHERE +entry_kind='provider_status' AND subject_type='normalized_v2'
				  AND (partition_id,entry_key) IN (
					SELECT partition_id,'provider:' || partition_id FROM (` + keys + `)
				  )`,
			Args: []any{requestID(), id, id},
		},
		{
			// Probe survivors once per affected role before deleting the old
			// bindings. This avoids rewriting every binding and its indexes
			// with a temporary marker while retaining stale-only role IDs.
			SQL: `DELETE FROM provider_authz_projection
				WHERE entry_kind='role_action' AND (partition_id, application_id) IN (
					WITH removed AS MATERIALIZED (` + targets + `)
					SELECT r.partition_id,r.application_id FROM (
						SELECT DISTINCT partition_id,application_id FROM provider_authz_projection
						WHERE +entry_kind='role_binding' AND (partition_id,entry_key) IN (
							SELECT partition_id,entry_key FROM removed
						)
					) r WHERE NOT EXISTS (
						SELECT 1 FROM provider_authz_projection b
						WHERE b.entry_kind='role_binding' AND b.partition_id=r.partition_id
						  AND b.application_id=r.application_id
						  AND NOT EXISTS (SELECT 1 FROM removed x
							WHERE x.partition_id=b.partition_id AND x.entry_key=b.entry_key)
					)
				)`,
			Args: []any{id, id},
		},
		{
			SQL: `DELETE FROM provider_authz_projection
				WHERE +entry_kind='role_binding' AND (partition_id,entry_key) IN (` + targets + `)`,
			Args: []any{id, id},
		},
	}
	// Inactive agreements can only remove grants. Avoid both restoration
	// statements, including the role-action lookup.
	if status != AgreementStatusActive {
		return stmts
	}
	return append(stmts,
		Statement{
			// Match RefreshProviderAuthzProjection's binding eligibility,
			// including on reactivation after the binding row was removed.
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, organization_id, subject_type, subject_id,
				 application_id, resource_type, resource_id, allow, valid_from, valid_until, payload_json)
				SELECT rb.provider_id, 'binding:' || rb.id, 'role_binding', rb.subject_organization_id,
					rb.subject_type, rb.subject_id, rb.role_id, rb.resource_type, rb.resource_id,
					1, ag.starts_at, ag.ends_at,
					json_object('roleId', rb.role_id, 'bindingId', rb.id, 'agreementId', ag.id)
				FROM role_bindings rb
				JOIN agreements ag ON ag.id=rb.agreement_id
				LEFT JOIN organizations o ON o.id=rb.subject_organization_id
				LEFT JOIN users u ON rb.subject_type='user' AND u.id=rb.subject_id
				LEFT JOIN organization_memberships om ON rb.subject_type='user'
					AND om.organization_id=rb.subject_organization_id AND om.user_id=rb.subject_id
				WHERE rb.agreement_id=? AND rb.state='active' AND ag.status='active'
				  AND rb.provider_id IN (` + initialized + `)
				  AND (rb.subject_organization_id='' OR (o.id IS NOT NULL AND o.inactivated_at IS NULL))
				  AND (rb.subject_type!='user' OR (u.active=1 AND (rb.subject_organization_id='' OR om.status='active')))`,
			Args: []any{id},
		},
		Statement{
			SQL: `INSERT INTO provider_authz_projection
				(partition_id, entry_key, entry_kind, application_id, action_id, allow)
				SELECT a.provider_id, 'role_action:' || json_array(ra.role_id, ra.action_id),
					'role_action', ra.role_id, ra.action_id, 1
				FROM (SELECT DISTINCT provider_id,role_id FROM role_bindings
					WHERE agreement_id=? AND state='active' AND provider_id IN (` + initialized + `)) r
				JOIN role_actions ra ON ra.role_id=r.role_id
				JOIN actions a ON a.id=ra.action_id AND a.provider_id=r.provider_id
				WHERE EXISTS (SELECT 1 FROM provider_authz_projection b
					WHERE b.entry_kind='role_binding' AND b.partition_id=r.provider_id AND b.application_id=r.role_id)
				ON CONFLICT(partition_id, entry_key) DO NOTHING`,
			Args: []any{id},
		},
	)
}
