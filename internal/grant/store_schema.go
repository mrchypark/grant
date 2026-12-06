package grant

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"github.com/mrchypark/rhiza"
	"strings"
	"time"
)

//go:embed store_schema.sql
var schemaSQL string

//go:embed store_indexes.sql
var indexesSQL string

//go:embed store_schema_goauthy_v4.sql
var goauthySchemaV4SQL string

//go:embed store_schema_pep_policy_v6.sql
var pepPolicySchemaV6SQL string

//go:embed store_schema_grpc_v7.sql
var grpcSchemaV7SQL string

//go:embed store_schema_authenticated_v8.sql
var authenticatedSchemaV8SQL string

//go:embed store_schema_delegated_v9.sql
var delegatedSchemaV9SQL string

const pepIdentityMigrationSQL = `ALTER TABLE provider_pep_clients RENAME TO provider_pep_clients_application_v1;
ALTER TABLE provider_pep_client_receipts RENAME TO provider_pep_client_receipts_application_v1;
CREATE TABLE provider_pep_clients (
 pep_client_id TEXT PRIMARY KEY,
 application_id TEXT,
 provider_id TEXT NOT NULL,
 lifecycle TEXT NOT NULL CHECK (lifecycle IN ('active', 'disabled', 'deleted')),
 valid_until TEXT,
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL,
 FOREIGN KEY (provider_id) REFERENCES service_providers(id)
);
CREATE TABLE provider_pep_client_receipts (
 receipt_id TEXT PRIMARY KEY,
 pep_client_id TEXT NOT NULL,
 application_id TEXT,
 provider_id TEXT NOT NULL,
 lifecycle TEXT NOT NULL,
 valid_until TEXT,
 changed_at TEXT NOT NULL,
 changed_by TEXT NOT NULL
);
INSERT INTO provider_pep_clients SELECT * FROM provider_pep_clients_application_v1;
INSERT INTO provider_pep_client_receipts SELECT * FROM provider_pep_client_receipts_application_v1;
DROP TABLE provider_pep_clients_application_v1;
DROP TABLE provider_pep_client_receipts_application_v1;
CREATE INDEX idx_provider_pep_clients_provider_lifecycle ON provider_pep_clients (provider_id, lifecycle, valid_until);`

func canonicalSchemaDigest() string {
	return digestBytes([]byte(schemaSQL + indexesSQL + goauthySchemaV4SQL + pepIdentityMigrationSQL + pepPolicySchemaV6SQL + grpcSchemaV7SQL + authenticatedSchemaV8SQL + delegatedSchemaV9SQL))
}

func legacySchemaDigestV8() string {
	return digestBytes([]byte(schemaSQL + indexesSQL + goauthySchemaV4SQL + pepIdentityMigrationSQL + pepPolicySchemaV6SQL + grpcSchemaV7SQL + authenticatedSchemaV8SQL))
}

func legacySchemaDigestV7() string {
	return digestBytes([]byte(schemaSQL + indexesSQL + goauthySchemaV4SQL + pepIdentityMigrationSQL + pepPolicySchemaV6SQL + grpcSchemaV7SQL))
}

func legacySchemaDigestV6() string {
	return digestBytes([]byte(schemaSQL + indexesSQL + goauthySchemaV4SQL + pepIdentityMigrationSQL + pepPolicySchemaV6SQL))
}

func legacySchemaDigestV5() string {
	return digestBytes([]byte(schemaSQL + indexesSQL + goauthySchemaV4SQL + pepIdentityMigrationSQL))
}

func legacySchemaDigestV4() string {
	return digestBytes([]byte(schemaSQL + indexesSQL + goauthySchemaV4SQL))
}

func legacySchemaDigestV3() string {
	return digestBytes([]byte(schemaSQL + indexesSQL))
}

const authzLookupIndexesSQL = `
CREATE INDEX IF NOT EXISTS idx_organization_memberships_user_org_status
 ON organization_memberships (user_id, organization_id, status);
CREATE INDEX IF NOT EXISTS idx_group_memberships_member_group
 ON group_memberships (organization_membership_id, group_id);
CREATE INDEX IF NOT EXISTS idx_role_bindings_resource_lookup
 ON role_bindings (provider_id, resource_type, resource_id, state, subject_type, subject_id);
CREATE INDEX IF NOT EXISTS idx_role_actions_action_role
 ON role_actions (action_id, role_id);`

const dropRetiredPatchDataTablesSQL = `
DROP TABLE IF EXISTS patch_data_authority_import_entities;
DROP TABLE IF EXISTS patch_data_authority_imports;`

func (s *Store) Migrate(ctx context.Context) error {
	if e := s.coarsePreflight(ctx, ReadStrong); e != nil {
		return e
	}
	var migrations []rhiza.Migration
	for _, group := range []struct{ name, sql string }{{"grant canonical tables", schemaSQL}, {"grant canonical indexes", indexesSQL}, {"grant restore activation", "CREATE TABLE IF NOT EXISTS grant_restore_activation (id TEXT PRIMARY KEY, snapshot_digest TEXT NOT NULL, cluster_id TEXT NOT NULL, activated_at TEXT NOT NULL)"}, {"grant qualified Goauthy identities", goauthySchemaV4SQL}, {"grant independent PEP identities", pepIdentityMigrationSQL}, {"grant PEP authorization policy", pepPolicySchemaV6SQL}, {"grant authz lookup indexes", authzLookupIndexesSQL}, {"drop retired patch_data_authority tables", dropRetiredPatchDataTablesSQL}} {
		var stmts []Statement
		for _, q := range strings.Split(group.sql, ";") {
			if strings.TrimSpace(q) != "" {
				stmts = append(stmts, Statement{SQL: q})
			}
		}
		migrations = append(migrations, rhiza.Migration{Version: int64(len(migrations) + 1), Name: group.name, Statements: stmts})
	}
	// The v7 DDL includes trigger bodies. Split only between complete statements.
	var grpcStatements []Statement
	for _, q := range strings.Split(strings.TrimSpace(grpcSchemaV7SQL), "\n\n") {
		grpcStatements = append(grpcStatements, Statement{SQL: q})
	}
	migrations = append(migrations, rhiza.Migration{Version: int64(len(migrations) + 1), Name: "grant gRPC capability catalogs", Statements: grpcStatements})
	var authenticatedStatements []Statement
	for _, q := range strings.Split(authenticatedSchemaV8SQL, ";") {
		if strings.TrimSpace(q) != "" {
			authenticatedStatements = append(authenticatedStatements, Statement{SQL: q})
		}
	}
	migrations = append(migrations, rhiza.Migration{Version: int64(len(migrations) + 1), Name: "grant authenticated user action policies", Statements: authenticatedStatements})
	migrations = append(migrations, rhiza.Migration{Version: int64(len(migrations) + 1), Name: "grant exact delegated authorization capabilities", Statements: []Statement{{SQL: delegatedSchemaV9SQL}}})
	// Retry precommit transient failures only. An unknown outcome must not be
	// resubmitted: a time budget does not guarantee retained request receipts.
	if err := retryNativeOutcome(ctx, func(ctx context.Context) error { return s.db.Migrate(ctx, migrations) }); err != nil {
		return fmt.Errorf("migrate Grant schema: %w", err)
	}
	return s.VerifySchema(ctx)
}
func retryNativeOutcome(ctx context.Context, call func(context.Context) error) error {
	bounded, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		err := call(bounded)
		if err == nil {
			return nil
		}
		if errors.Is(err, rhiza.ErrCommitUnknown) {
			return err
		}
		if !errors.Is(err, rhiza.ErrDurabilityUnavailable) && !errors.Is(err, rhiza.ErrNotReady) && !errors.Is(err, rhiza.ErrQuorumUnavailable) {
			return err
		}
		select {
		case <-bounded.Done():
			return fmt.Errorf("native outcome unresolved (%w): %w", err, bounded.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func (s *Store) VerifySchema(ctx context.Context) error {
	return s.verifySchemaAt(ctx, ReadStrong)
}
func (s *Store) verifySchemaAt(ctx context.Context, consistency string) error {
	rows, err := s.Query(ctx, consistency, `SELECT
 (SELECT COUNT(*) FROM actions WHERE visibility_granting<>0)+(SELECT COUNT(*) FROM role_action_field_views)+(SELECT COUNT(*) FROM field_view_policy_audit_outbox) AS invalid,
 (SELECT COUNT(*) FROM sqlite_schema WHERE
 (type='table' AND name IN ('provider_grpc_capability_sets','provider_grpc_capability_active')) OR
 (type='trigger' AND tbl_name='actions' AND name IN ('provider_grpc_active_action_delete','provider_grpc_active_action_rekey'))) AS grpc_objects`)
	if err != nil {
		return err
	}
	if rowInt(rows[0], "invalid") != 0 {
		return fmt.Errorf("active legacy field authorization is incompatible with coarse deployment")
	}
	if rowInt(rows[0], "grpc_objects") != 4 {
		return fmt.Errorf("gRPC capability schema is incomplete")
	}
	if _, err := s.Query(ctx, consistency, "SELECT provider_id,action_id,resource_type,selection_mode,state,updated_at,updated_by,delegated_authorization_capability_id FROM authenticated_user_action_policies LIMIT 0"); err != nil {
		return fmt.Errorf("authenticated user policy schema is incomplete: %w", err)
	}
	return s.coarsePreflight(ctx, consistency)
}
func (s *Store) coarsePreflight(ctx context.Context, consistency string) error {
	optional, e := s.Query(ctx, consistency, "SELECT name FROM sqlite_schema WHERE type='table' AND name IN('actions','role_action_field_views','field_view_policy_audit_outbox','field_view_policy_audit_deliveries','mask_catalog_manifests','mask_catalog_active')")
	if e != nil {
		return e
	}
	for _, r := range optional {
		table := rowString(r, "name")
		query := "SELECT COUNT(*) AS n FROM " + quoteIdentifier(table)
		if table == "actions" {
			query += " WHERE visibility_granting<>0"
		}
		counts, e := s.Query(ctx, consistency, query)
		if e != nil {
			return e
		}
		if rowInt(counts[0], "n") > 0 {
			return fmt.Errorf("active legacy %s blocks coarse deployment", table)
		}
	}
	return nil
}
