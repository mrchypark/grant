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

//go:embed store_schema_delegation.sql
var delegationDDL string

//go:embed store_schema_projection.sql
var authzProjectionDDL string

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
	return digestBytes([]byte(schemaSQL + indexesSQL + goauthySchemaV4SQL + pepIdentityMigrationSQL + pepPolicySchemaV6SQL + grpcSchemaV7SQL + delegationDDL))
}

func legacySchemaDigestV5() string {
	return digestBytes([]byte(schemaSQL + indexesSQL + goauthySchemaV4SQL + pepIdentityMigrationSQL))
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

const dropRetiredLegacyTablesSQL = `
DROP TABLE IF EXISTS organization_hierarchy_edges;
DROP TABLE IF EXISTS auth_identity_cache;
DROP TABLE IF EXISTS grant_restore_activation;
DROP TABLE IF EXISTS role_action_field_views;
DROP TABLE IF EXISTS field_view_policy_audit_outbox;`

const cleanupSchemaV14SQL = `
ALTER TABLE organizations DROP COLUMN business_no;
ALTER TABLE actions DROP COLUMN visibility_granting;
DROP INDEX IF EXISTS idx_applications_rauthy_client_id_unique;
ALTER TABLE applications RENAME COLUMN rauthy_client_id TO oauth_client_id;
CREATE UNIQUE INDEX IF NOT EXISTS idx_applications_oauth_client_id_unique ON applications (oauth_client_id) WHERE oauth_client_id IS NOT NULL AND TRIM(oauth_client_id) <> '';
CREATE INDEX IF NOT EXISTS idx_provider_pep_client_receipts_lookup ON provider_pep_client_receipts (provider_id, pep_client_id, policy_revision DESC, changed_at DESC, receipt_id DESC);`

const dropLegacyPEPApplicationIDV15SQL = `
ALTER TABLE provider_pep_clients DROP COLUMN application_id;
ALTER TABLE provider_pep_client_receipts DROP COLUMN application_id;
CREATE INDEX IF NOT EXISTS idx_task_delegations_user_org_expires ON task_delegations (user_id, organization_id, expires_at DESC, id DESC);`

func grantSchemaMigrations() []rhiza.Migration {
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
	var tasks []Statement
	for _, q := range strings.Split(strings.TrimSpace(delegationDDL), "\n\n") {
		tasks = append(tasks, Statement{SQL: q})
	}
	migrations = append(migrations, rhiza.Migration{Version: int64(len(migrations) + 1), Name: "grant task delegations", Statements: tasks})
	migrations = append(migrations, rhiza.Migration{Version: int64(len(migrations) + 1), Name: "grant provider authz projection", Statements: []Statement{{SQL: strings.TrimSpace(authzProjectionDDL)}}})
	migrations = append(migrations, rhiza.Migration{Version: int64(len(migrations) + 1), Name: "grant record scope org index", Statements: []Statement{{SQL: "CREATE INDEX IF NOT EXISTS idx_role_bindings_org_scope ON role_bindings (provider_id, resource_type, subject_organization_id, state, resource_id)"}}})
	var dropLegacy []Statement
	for _, q := range strings.Split(dropRetiredLegacyTablesSQL, ";") {
		if strings.TrimSpace(q) != "" {
			dropLegacy = append(dropLegacy, Statement{SQL: q})
		}
	}
	migrations = append(migrations, rhiza.Migration{Version: int64(len(migrations) + 1), Name: "drop retired legacy tables", Statements: dropLegacy})
	var cleanupV14 []Statement
	for _, q := range strings.Split(cleanupSchemaV14SQL, ";") {
		if strings.TrimSpace(q) != "" {
			cleanupV14 = append(cleanupV14, Statement{SQL: q})
		}
	}
	migrations = append(migrations, rhiza.Migration{Version: int64(len(migrations) + 1), Name: "cleanup unused columns and generalize oauth_client_id", Statements: cleanupV14})
	var dropPEPAppIDV15 []Statement
	for _, q := range strings.Split(dropLegacyPEPApplicationIDV15SQL, ";") {
		if strings.TrimSpace(q) != "" {
			dropPEPAppIDV15 = append(dropPEPAppIDV15, Statement{SQL: q})
		}
	}
	migrations = append(migrations, rhiza.Migration{Version: int64(len(migrations) + 1), Name: "drop legacy PEP application_id columns", Statements: dropPEPAppIDV15})
	// V1-V15 are immutable: deployed databases compare their ledger on open.
	return append(migrations, rhiza.Migration{Version: 16, Name: "grant agreement projection lookup indexes", Statements: []Statement{
		{SQL: `CREATE INDEX idx_pap_kind_partition_role ON provider_authz_projection(entry_kind, partition_id, application_id)`},
		{SQL: `CREATE INDEX idx_pap_agreement ON provider_authz_projection(json_extract(payload_json,'$.agreementId'), partition_id, entry_key) WHERE entry_kind='role_binding'`},
		{SQL: `CREATE INDEX idx_role_bindings_active_agreement ON role_bindings(agreement_id, provider_id, role_id, id) WHERE state='active'`},
	}})
}

func (s *Store) Migrate(ctx context.Context) error {
	if e := s.coarsePreflight(ctx, ReadStrong); e != nil {
		return e
	}
	migrations := grantSchemaMigrations()
	// Retry precommit transient failures only. An unknown outcome must not be
	// resubmitted: a time budget does not guarantee retained request receipts.
	if err := retryNativeOutcome(ctx, func(ctx context.Context) error { return s.dbMigrate(ctx, migrations) }); err != nil {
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

var errSchemaIncomplete = errors.New("required schema objects (gRPC capability / provider_authz_projection / V16 indexes) are incomplete")

func (s *Store) verifySchemaAt(ctx context.Context, consistency string) error {
	rows, err := s.Query(ctx, consistency, `SELECT
 (SELECT COUNT(*) FROM sqlite_schema WHERE
 (type='table' AND name IN ('provider_grpc_capability_sets','provider_grpc_capability_active','provider_authz_projection')) OR
 (type='trigger' AND tbl_name='actions' AND name IN ('provider_grpc_active_action_delete','provider_grpc_active_action_rekey')) OR
 (type='index' AND tbl_name='provider_authz_projection' AND name IN ('idx_pap_kind_partition_role','idx_pap_agreement')) OR
 (type='index' AND tbl_name='role_bindings' AND name='idx_role_bindings_active_agreement')) AS required_objects`)
	if err != nil {
		return err
	}
	if rowInt(rows[0], "required_objects") != 8 {
		return errSchemaIncomplete
	}
	return s.coarsePreflight(ctx, consistency)
}
func (s *Store) coarsePreflight(ctx context.Context, consistency string) error {
	return checkCoarseSchema(ctx, func(sql string) ([]map[string]any, error) {
		return s.Query(ctx, consistency, sql)
	})
}

const legacyVisibilitySQL = "SELECT 1 FROM pragma_table_info('actions') WHERE name='visibility_granting'"

// A peer may commit v13 or v14 between discovery and COUNT. Only restart
// the read-only scan for a confirmed removal, once per retired object.
// Never skip the remaining checks or replay a migration.
func checkCoarseSchema(ctx context.Context, query func(string) ([]map[string]any, error)) error {
	rechecked := make(map[string]bool)
scan:
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		optional, err := query("SELECT name FROM sqlite_schema WHERE type='table' AND name IN('actions','role_action_field_views','field_view_policy_audit_outbox','field_view_policy_audit_deliveries','mask_catalog_manifests','mask_catalog_active')")
		if err != nil {
			return err
		}
		for _, r := range optional {
			table := rowString(r, "name")
			sql := "SELECT COUNT(*) AS n FROM " + quoteIdentifier(table)
			if table == "actions" {
				cols, err := query(legacyVisibilitySQL)
				if err != nil {
					return err
				}
				if len(cols) == 0 {
					continue
				}
				sql += " WHERE visibility_granting<>0"
			}
			counts, err := query(sql)
			if err != nil {
				if ctx.Err() != nil || rechecked[table] {
					return err
				}
				confirm := coarseDropConfirmation(table, err)
				if confirm == "" {
					return err
				}
				rows, checkErr := query(confirm)
				if checkErr != nil {
					return errors.Join(err, checkErr)
				}
				if len(rows) != 0 {
					return err
				}
				rechecked[table] = true
				continue scan
			}
			if rowInt(counts[0], "n") > 0 {
				return fmt.Errorf("active legacy %s blocks coarse deployment", table)
			}
		}
		return nil
	}
}

// The SQLite diagnostic is only a candidate. Confirm the exact v13/v14
// object disappeared before discarding the failed scan.
func coarseDropConfirmation(table string, err error) string {
	var diagnostic, sql string
	switch table {
	case "role_action_field_views", "field_view_policy_audit_outbox":
		diagnostic = "no such table: " + table
		sql = "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='" + table + "'"
	case "actions":
		diagnostic = "no such column: visibility_granting"
		// A missing actions table is not a v14 column removal.
		sql = "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE type='table' AND name='actions') OR EXISTS (" + legacyVisibilitySQL + ")"
	default:
		return ""
	}
	_, tail, found := strings.Cut(err.Error(), diagnostic)
	if !found || (tail != "" && !strings.ContainsAny(tail[:1], " \t\n)")) {
		return ""
	}
	return sql
}
