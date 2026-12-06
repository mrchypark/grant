package grant

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/mrchypark/rhiza"
	_ "github.com/ncruces/go-sqlite3/driver"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

type SnapshotTable struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
	Rows    [][]any  `json:"rows"`
	Count   int64    `json:"count"`
	Digest  string   `json:"digest"`
}
type StoreSnapshot struct {
	ClusterID    string          `json:"clusterId,omitempty"`
	Version      int             `json:"version"`
	Backend      string          `json:"backend"`
	CreatedAt    string          `json:"createdAt"`
	SchemaDigest string          `json:"schemaDigest"`
	Tables       []SnapshotTable `json:"tables"`
	Digest       string          `json:"digest"`
}

func applicationTables() []string {
	names := append(v7ApplicationTables(), schemaTables(authenticatedSchemaV8SQL)...)
	sort.Strings(names)
	return names
}

func v7ApplicationTables() []string {
	names := append(legacyApplicationTables(), schemaTables(grpcSchemaV7SQL)...)
	sort.Strings(names)
	return names
}

func legacyApplicationTables() []string {
	names := schemaTables(schemaSQL)
	names = slices.DeleteFunc(names, func(name string) bool {
		return name == "grant_import_payloads" || name == "patch_data_authority_imports" || name == "patch_data_authority_import_entities"
	})
	sort.Strings(names)
	return names
}

func schemaTables(ddl string) []string {
	re := regexp.MustCompile(`CREATE TABLE (?:IF NOT EXISTS )?([a-z_][a-z_0-9]*)`)
	var names []string
	for _, m := range re.FindAllStringSubmatch(ddl, -1) {
		names = append(names, m[1])
	}
	return names
}
func snapshotDigest(s StoreSnapshot) (string, error) {
	s.Digest = ""
	v, e := canonicalJSON(s, "")
	return digestBytes([]byte(v)), e
}
func tableDigest(t SnapshotTable) (string, error) {
	t.Digest = ""
	t.Rows = append([][]any(nil), t.Rows...)
	sort.Slice(t.Rows, func(i, j int) bool {
		a, _ := canonicalJSON(t.Rows[i], "")
		b, _ := canonicalJSON(t.Rows[j], "")
		return a < b
	})
	v, e := canonicalJSON(t, "")
	return digestBytes([]byte(v)), e
}
func (s *Store) ExportSnapshot(ctx context.Context) (StoreSnapshot, error) {
	out := StoreSnapshot{Version: 1, Backend: "rhiza", CreatedAt: nowString(), SchemaDigest: canonicalSchemaDigest(), Tables: []SnapshotTable{}}
	out.ClusterID = s.cfg.Database.ClusterID
	if s.cfg.Database.Rhiza.ClusterID != "" {
		out.ClusterID = s.cfg.Database.Rhiza.ClusterID
	}
	var queries []string
	for _, name := range applicationTables() {
		r, e := s.QueryRaw(ctx, ReadStrong, "SELECT * FROM "+quoteIdentifier(name)+" LIMIT 0")
		if e != nil {
			return out, e
		}
		cols := r.Columns
		parts := make([]string, len(cols))
		for i, c := range cols {
			parts[i] = quoteIdentifier(c)
		}
		out.Tables = append(out.Tables, SnapshotTable{Name: name, Columns: cols, Rows: [][]any{}})
		qcols := strings.Join(parts, ",")
		queries = append(queries, "SELECT '"+name+"' AS table_name, 0 AS kind, json_array(COUNT(*)) AS payload FROM "+quoteIdentifier(name), "SELECT '"+name+"',1,json_group_array(json(row_json)) FROM (SELECT json_array("+qcols+") AS row_json FROM "+quoteIdentifier(name)+" ORDER BY "+qcols+")")
	}
	// All table rows and authoritative counts come from one SQLite read snapshot.
	rows, e := s.Query(ctx, ReadStrong, "WITH RECURSIVE chunks(table_name,kind,payload,remaining,ordinal) AS (SELECT table_name,kind,substr(payload,1,60000),substr(payload,60001),0 FROM ("+strings.Join(queries, " UNION ALL ")+") UNION ALL SELECT table_name,kind,substr(remaining,1,60000),substr(remaining,60001),ordinal+1 FROM chunks WHERE remaining<>'' ) SELECT table_name,kind,payload FROM chunks ORDER BY table_name,kind,ordinal")
	if e != nil {
		return out, e
	}
	byName := map[string]*SnapshotTable{}
	for i := range out.Tables {
		byName[out.Tables[i].Name] = &out.Tables[i]
	}
	var merged []map[string]any
	for _, r := range rows {
		if len(merged) > 0 && rowString(merged[len(merged)-1], "table_name") == rowString(r, "table_name") && rowInt(merged[len(merged)-1], "kind") == rowInt(r, "kind") {
			m := merged[len(merged)-1]
			m["payload"] = rowString(m, "payload") + rowString(r, "payload")
		} else {
			merged = append(merged, r)
		}
	}
	for _, r := range merged {
		t := byName[rowString(r, "table_name")]
		var values []any
		d := json.NewDecoder(strings.NewReader(rowString(r, "payload")))
		d.UseNumber()
		if e = d.Decode(&values); e != nil {
			return out, e
		}
		values, e = normalizeWireArgs(values)
		if e != nil {
			return out, e
		}
		if rowInt(r, "kind") == 0 {
			t.Count = values[0].(int64)
		} else {
			for _, v := range values {
				row, ok := v.([]any)
				if !ok {
					return out, fmt.Errorf("invalid snapshot row group")
				}
				row, e = normalizeWireArgs(row)
				if e != nil {
					return out, e
				}
				t.Rows = append(t.Rows, row)
			}
		}
	}
	for i := range out.Tables {
		t := &out.Tables[i]
		if int64(len(t.Rows)) != t.Count {
			return out, fmt.Errorf("snapshot count mismatch for %s", t.Name)
		}
		t.Digest, e = tableDigest(*t)
		if e != nil {
			return out, e
		}
	}
	out.Digest, e = snapshotDigest(out)
	return out, e
}
func WriteStoreSnapshot(path string, snap StoreSnapshot) error {
	if err := ValidateStoreSnapshot(snap); err != nil {
		return err
	}
	b, e := json.Marshal(snap)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}
func ReadStoreSnapshot(path string) (StoreSnapshot, error) {
	var s StoreSnapshot
	b, e := os.ReadFile(path)
	if e != nil {
		return s, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	d.UseNumber()
	if e = d.Decode(&s); e != nil {
		return s, e
	}
	for i := range s.Tables {
		for j := range s.Tables[i].Rows {
			s.Tables[i].Rows[j], e = normalizeWireArgs(s.Tables[i].Rows[j])
			if e != nil {
				return s, e
			}
		}
	}
	return s, ValidateStoreSnapshot(s)
}
func snapshotHasPEPPolicy(digest string) bool {
	return digest == canonicalSchemaDigest() || digest == legacySchemaDigestV8() || digest == legacySchemaDigestV7() || digest == legacySchemaDigestV6()
}

func ValidateStoreSnapshot(s StoreSnapshot) error {
	current := s.SchemaDigest == canonicalSchemaDigest()
	if s.Version != 1 || (!current && s.SchemaDigest != legacySchemaDigestV8() && s.SchemaDigest != legacySchemaDigestV7() && s.SchemaDigest != legacySchemaDigestV6() && s.SchemaDigest != legacySchemaDigestV5() && s.SchemaDigest != legacySchemaDigestV4() && s.SchemaDigest != legacySchemaDigestV3()) {
		return fmt.Errorf("snapshot schema mismatch")
	}
	expected := legacyApplicationTables()
	if current || s.SchemaDigest == legacySchemaDigestV8() {
		expected = applicationTables()
	} else if s.SchemaDigest == legacySchemaDigestV7() {
		expected = v7ApplicationTables()
	}
	hasPEPPolicy := snapshotHasPEPPolicy(s.SchemaDigest)
	if len(s.Tables) != len(expected) {
		return fmt.Errorf("snapshot table inventory mismatch")
	}
	for i, t := range s.Tables {
		if t.Name != expected[i] || int64(len(t.Rows)) != t.Count {
			return fmt.Errorf("snapshot count/inventory mismatch")
		}
		if t.Name == "authenticated_user_action_policies" {
			columns := authenticatedPolicySnapshotColumns()
			if s.SchemaDigest == legacySchemaDigestV8() {
				columns = columns[:7]
			}
			if !slices.Equal(t.Columns, columns) {
				return fmt.Errorf("snapshot authenticated policy columns mismatch")
			}
			seen := map[string]bool{}
			for _, row := range t.Rows {
				if len(row) != len(columns) {
					return fmt.Errorf("snapshot authenticated policy row mismatch")
				}
				values := make([]string, len(columns))
				for i, v := range row {
					var ok bool
					values[i], ok = v.(string)
					if !ok {
						return fmt.Errorf("snapshot authenticated policy value mismatch")
					}
				}
				policy := AuthenticatedUserActionPolicy{ProviderID: values[0], ActionID: values[1], ResourceType: values[2], SelectionMode: values[3], State: values[4]}
				if len(values) == 8 {
					policy.DelegatedAuthorizationCapabilityID = values[7]
				}
				key := strings.Join(values[:4], "\x00")
				if !validAuthenticatedUserPolicy(policy) || seen[key] {
					return fmt.Errorf("snapshot authenticated policy invalid or duplicated")
				}
				seen[key] = true
			}
		}
		// V6 appends policy columns; legacy snapshots must retain their old shape.
		var pepColumns []string
		switch t.Name {
		case "provider_pep_clients":
			pepColumns = []string{"pep_client_id", "application_id", "provider_id", "lifecycle", "valid_until", "created_at", "updated_at"}
		case "provider_pep_client_receipts":
			pepColumns = []string{"receipt_id", "pep_client_id", "application_id", "provider_id", "lifecycle", "valid_until", "changed_at", "changed_by"}
		}
		if pepColumns != nil && hasPEPPolicy {
			pepColumns = append(pepColumns, "authorization_mode", "policy_revision")
		}
		if pepColumns != nil && !slices.Equal(t.Columns, pepColumns) {
			return fmt.Errorf("snapshot PEP columns mismatch: %s", t.Name)
		}
		for _, r := range t.Rows {
			if len(r) != len(t.Columns) {
				return fmt.Errorf("snapshot row shape mismatch")
			}
			if pepColumns != nil && hasPEPPolicy {
				mode, ok := r[len(r)-2].(string)
				revision, integer := r[len(r)-1].(int64)
				if !ok || (mode != "application" && mode != "user") || !integer || revision < 1 {
					return fmt.Errorf("snapshot PEP policy is invalid: %s", t.Name)
				}
			}
		}
		d, e := tableDigest(t)
		if e != nil || d != t.Digest {
			return fmt.Errorf("snapshot table digest mismatch")
		}
	}
	d, e := snapshotDigest(s)
	if e != nil || d != s.Digest {
		return fmt.Errorf("snapshot digest mismatch")
	}
	if current || s.SchemaDigest == legacySchemaDigestV8() || s.SchemaDigest == legacySchemaDigestV7() {
		return validateGRPCSnapshot(s.Tables)
	}
	if s.SchemaDigest == legacySchemaDigestV3() {
		if e := validateLegacyV3IdentityRows(s); e != nil {
			return e
		}
	}
	return nil
}

// Compare restored legacy rows after SQLite has supplied the v6 defaults,
// without changing the source digest used by admission and restore receipts.
func restoredTableDigest(source SnapshotTable, schemaDigest string) (string, error) {
	if schemaDigest == legacySchemaDigestV8() && source.Name == "authenticated_user_action_policies" {
		source.Columns = append(append([]string(nil), source.Columns...), "delegated_authorization_capability_id")
		rows := make([][]any, len(source.Rows))
		for i, row := range source.Rows {
			rows[i] = append(append([]any(nil), row...), "")
		}
		source.Rows = rows
		return tableDigest(source)
	}
	if snapshotHasPEPPolicy(schemaDigest) || (source.Name != "provider_pep_clients" && source.Name != "provider_pep_client_receipts") {
		return source.Digest, nil
	}
	source.Columns = append(append([]string(nil), source.Columns...), "authorization_mode", "policy_revision")
	rows := make([][]any, len(source.Rows))
	for i, row := range source.Rows {
		rows[i] = append(append([]any(nil), row...), "application", int64(1))
	}
	source.Rows = rows
	return tableDigest(source)
}

// Verify by name because the gRPC tables sort into the old inventory.
// Legacy input must restore every source table and leave both new tables empty.
func verifyRestoredSnapshotTables(source, restored StoreSnapshot) error {
	inventory := applicationTables()
	if restored.SchemaDigest != canonicalSchemaDigest() || len(restored.Tables) != len(inventory) {
		return fmt.Errorf("restored canonical inventory mismatch")
	}
	byName := make(map[string]SnapshotTable, len(source.Tables))
	for _, t := range source.Tables {
		byName[t.Name] = t
	}
	for i, name := range inventory {
		t := restored.Tables[i]
		if t.Name != name {
			return fmt.Errorf("restored canonical inventory mismatch: %s", name)
		}
		original, ok := byName[t.Name]
		if !ok {
			columns := grpcSnapshotColumns(t.Name)
			if t.Name == "authenticated_user_action_policies" {
				columns = authenticatedPolicySnapshotColumns()
			}
			if source.SchemaDigest == canonicalSchemaDigest() ||
				columns == nil || !slices.Equal(t.Columns, columns) || t.Count != 0 || len(t.Rows) != 0 {
				return fmt.Errorf("unexpected restored table: %s", t.Name)
			}
			continue
		}
		expected, err := restoredTableDigest(original, source.SchemaDigest)
		if err != nil {
			return err
		}
		if t.Digest != expected {
			return fmt.Errorf("restored table digest mismatch: %s", t.Name)
		}
		delete(byName, t.Name)
	}
	if len(byName) != 0 {
		return fmt.Errorf("restore omitted source tables")
	}
	return nil
}

func grpcSnapshotColumns(table string) []string {
	switch table {
	case "provider_grpc_capability_sets":
		return []string{"provider_id", "generation", "catalog_digest", "canonical_json", "created_at"}
	case "provider_grpc_capability_active":
		return []string{"provider_id", "generation", "catalog_digest", "activated_at"}
	default:
		return nil
	}
}

func validateGRPCSnapshot(tables []SnapshotTable) error {
	byName := make(map[string]SnapshotTable, len(tables))
	for _, t := range tables {
		byName[t.Name] = t
		if columns := grpcSnapshotColumns(t.Name); columns != nil && !slices.Equal(t.Columns, columns) {
			return fmt.Errorf("snapshot gRPC columns mismatch: %s", t.Name)
		}
	}
	sets := byName["provider_grpc_capability_sets"]
	active := byName["provider_grpc_capability_active"]
	if len(sets.Rows) == 0 && len(active.Rows) == 0 {
		return nil
	}
	providerTable := byName["service_providers"]
	providerIDColumn := slices.Index(providerTable.Columns, "id")
	actionTable := byName["actions"]
	actionIDColumn := slices.Index(actionTable.Columns, "id")
	actionOwnerColumn := slices.Index(actionTable.Columns, "provider_id")
	if providerIDColumn < 0 || actionIDColumn < 0 || actionOwnerColumn < 0 {
		return fmt.Errorf("snapshot is missing gRPC reference columns")
	}
	providers := make(map[string]bool, len(providerTable.Rows))
	for _, row := range providerTable.Rows {
		id, _ := row[providerIDColumn].(string)
		providers[id] = true
	}
	owners := make(map[string]string, len(actionTable.Rows))
	for _, row := range actionTable.Rows {
		id, _ := row[actionIDColumn].(string)
		owner, _ := row[actionOwnerColumn].(string)
		owners[id] = owner
	}
	generations := make(map[string]map[int64]GRPCCatalog)
	for _, row := range sets.Rows {
		provider, _ := row[0].(string)
		generation, _ := row[1].(int64)
		digest, _ := row[2].(string)
		payload, _ := row[3].(string)
		createdAt, _ := row[4].(string)
		catalog, err := decodeGRPCCatalog(provider, uint64(generation), digest, payload)
		if err != nil || !providers[provider] || createdAt == "" {
			return fmt.Errorf("invalid gRPC catalog in snapshot")
		}
		if generations[provider] == nil {
			generations[provider] = make(map[int64]GRPCCatalog)
		}
		if _, exists := generations[provider][generation]; exists {
			return fmt.Errorf("duplicate gRPC generation in snapshot")
		}
		generations[provider][generation] = catalog
	}
	for _, catalogs := range generations {
		for generation := range catalogs {
			if generation > int64(len(catalogs)) {
				return fmt.Errorf("missing gRPC generation in snapshot")
			}
		}
	}
	seen := make(map[string]bool, len(active.Rows))
	for _, row := range active.Rows {
		provider, _ := row[0].(string)
		generation, _ := row[1].(int64)
		digest, _ := row[2].(string)
		activatedAt, _ := row[3].(string)
		catalog, found := generations[provider][generation]
		if seen[provider] || !found || catalog.CatalogDigest != digest || activatedAt == "" {
			return fmt.Errorf("invalid gRPC active pointer in snapshot")
		}
		seen[provider] = true
		// Administrative retirement may leave missing or reassigned actions
		// in an inactive generation. It is history, not restorable authority;
		// activation always rechecks ownership against the live registry.
		for _, capability := range catalog.Capabilities {
			if owners[capability.ActionID] != provider {
				return fmt.Errorf("invalid gRPC active action owner in snapshot")
			}
		}
	}
	return nil
}

// A v3 snapshot is admitted only as frozen pre-Goauthy state. Its identity
// tuples must satisfy the v3 namespace rules and contain no Goauthy rows, which
// v4 would otherwise reject during the atomic table rebuild.
func validateLegacyV3IdentityRows(s StoreSnapshot) error {
	for _, table := range s.Tables {
		if table.Name != "user_identities" {
			continue
		}
		columns := map[string]int{}
		for i, name := range table.Columns {
			columns[name] = i
		}
		for _, row := range table.Rows {
			provider, issuer, collection, ok := snapshotIdentityTuple(row, columns)
			if !ok {
				return fmt.Errorf("legacy snapshot identity shape is invalid")
			}
			if provider == "goauthy" || (provider == "pocketbase" && (issuer == "" || collection == "")) || (provider != "pocketbase" && (issuer != "" || collection != "")) {
				return fmt.Errorf("legacy snapshot contains incompatible identity namespace")
			}
		}
		return nil
	}
	return fmt.Errorf("legacy snapshot is missing user_identities")
}

func snapshotIdentityTuple(row []any, columns map[string]int) (provider, issuer, collection string, ok bool) {
	values := []*string{&provider, &issuer, &collection}
	for i, name := range []string{"provider", "issuer", "collection_id"} {
		position, found := columns[name]
		if !found || position >= len(row) {
			return "", "", "", false
		}
		value, isString := row[position].(string)
		if !isString {
			return "", "", "", false
		}
		*values[i] = value
	}
	return provider, issuer, collection, true
}
func RestoreStoreSnapshot(ctx context.Context, cfg Config, snap StoreSnapshot) (result error) {
	if e := ValidateStoreSnapshot(snap); e != nil {
		return e
	}
	if _, e := os.Lstat(cfg.Database.DataDir); !os.IsNotExist(e) {
		return fmt.Errorf("restore requires a new, absent data directory")
	}
	clusterID := "offline"
	phase := "target_binding"
	var diagnosticCause error
	pendingBody := []byte(snap.Digest)
	if len(cfg.Database.Members) > 0 || len(cfg.Database.Rhiza.Members) > 0 || len(cfg.Database.RemoteNodes) > 0 || (cfg.Database.RuntimeMode != "" && cfg.Database.RuntimeMode != "embedded") || cfg.Database.LocalNodeRole == "learner" || cfg.Database.Rhiza.ObjStoreProvider != "" || cfg.Database.Rhiza.ObjStoreEndpoint != "" || cfg.Database.Rhiza.ObjStoreDir != "" || cfg.Database.Rhiza.ObjStoreBucket != "" {
		c, err := singleVoterRestoreConfig(cfg, snap)
		if err != nil {
			return err
		}
		// Listing proves observed vacancy, not a lock. The operator must freeze
		// writers and reserve this dedicated namespace for this sole importer.
		if err = restoreNamespaceEmpty(ctx, c); err != nil {
			return err
		}
		defer func() {
			if result != nil {
				// Rhiza may wrap cloud SDK errors containing signed URLs.
				cause := result
				if diagnosticCause != nil {
					cause = diagnosticCause
				}
				result = safeRestoreError(phase, cause)
			}
		}()
		cfg.Database.Rhiza = c
		clusterID = c.ClusterID
		// This fingerprints the seed attempt only; normal OpenStore does not
		// enforce seed durability/listener settings after verified completion.
		target, err := canonicalJSON(c, "")
		if err != nil {
			return fmt.Errorf("encode restore target binding")
		}
		pendingBody, err = json.Marshal(map[string]string{"sourceDigest": snap.Digest, "targetDigest": digestBytes([]byte(target)), "clusterId": clusterID})
		if err != nil {
			return err
		}
	}
	phase = "create_directory"
	if e := os.Mkdir(cfg.Database.DataDir, 0700); e != nil {
		return e
	}
	pending := filepath.Join(cfg.Database.DataDir, "grant-restore-pending.json")
	phase = "pending_marker"
	if e := writeDurableExclusive(pending, pendingBody); e != nil {
		return e
	}
	phase = "open_store"
	s, e := openStore(ctx, cfg, true, nil)
	if e != nil {
		return e
	}
	closed := false
	defer func() {
		if !closed {
			_ = s.Close()
		}
	}()
	phase = "import"
	if e = s.restoreCanonicalAtomic(ctx, snap, clusterID); e != nil {
		return e
	}
	phase = "verify_export"
	restored, e := s.ExportSnapshot(ctx)
	if e != nil {
		return e
	}
	phase = "verify_tables"
	if e = verifyRestoredSnapshotTables(snap, restored); e != nil {
		return e
	}
	phase = "verify_schema"
	if e = s.VerifySchema(ctx); e != nil {
		return e
	}
	phase = "verify_receipt"
	receipt, e := s.Query(ctx, ReadStrong, "SELECT snapshot_digest,cluster_id FROM grant_restore_activation WHERE id='active'")
	if e != nil || len(receipt) != 1 || rowString(receipt[0], "snapshot_digest") != snap.Digest || rowString(receipt[0], "cluster_id") != clusterID {
		diagnosticCause = e
		return fmt.Errorf("restore activation receipt verification failed")
	}
	phase = "close"
	closeErr := s.Close()
	closed = true
	if closeErr != nil {
		diagnosticCause = closeErr
		return fmt.Errorf("restore close failed; pending evidence retained")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	phase = "finalize_marker"
	marker := map[string]string{"sourceDigest": snap.Digest, "verifiedAt": nowString(), "backend": "rhiza", "clusterId": clusterID}
	b, _ := json.Marshal(marker)
	if e = writeDurableExclusive(filepath.Join(cfg.Database.DataDir, "grant-cutover-verified.json"), b); e != nil {
		return e
	}
	if e = os.Remove(pending); e != nil {
		return e
	}
	return syncDirectory(cfg.Database.DataDir)
}

// Only fixed phase names and recognized public sentinels may reach this message.
// Never wrap the cause: native errors can contain credentials or signed URLs.
func safeRestoreError(phase string, cause error) error {
	switch phase {
	case "target_binding", "create_directory", "pending_marker", "open_store", "import", "verify_export", "verify_tables", "verify_schema", "verify_receipt", "close", "finalize_marker":
	default:
		phase = "unknown"
	}
	class := "unknown"
	for _, candidate := range []struct {
		err  error
		name string
	}{
		{rhiza.ErrCommitUnknown, "commit_unknown"},
		{context.DeadlineExceeded, "deadline"},
		{context.Canceled, "canceled"},
		{rhiza.ErrNotReady, "not_ready"},
		{rhiza.ErrQuorumUnavailable, "quorum_unavailable"},
		{rhiza.ErrDurabilityUnavailable, "durability_unavailable"},
	} {
		if errors.Is(cause, candidate.err) {
			class = candidate.name
			break
		}
	}
	return fmt.Errorf("single-voter restore failed; target evidence retained, do not reset or reuse its namespace; phase=%s error_class=%s", phase, class)
}

func syncDirectory(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func writeDurableExclusive(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return syncDirectory(filepath.Dir(path))
}
func ExportLegacySQLite(ctx context.Context, path string) (StoreSnapshot, error) {
	out := StoreSnapshot{Version: 1, Backend: "hiqlite-sqlite", CreatedAt: nowString(), SchemaDigest: legacySchemaDigestV3(), Tables: []SnapshotTable{}}
	abs, e := filepath.Abs(path)
	if e != nil {
		return out, e
	}
	if info, e := os.Stat(abs); e != nil || !info.Mode().IsRegular() {
		return out, fmt.Errorf("legacy SQLite path must be an existing regular file")
	}
	u := url.URL{Scheme: "file", Path: abs}
	q := u.Query()
	q.Set("mode", "ro")
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite3", u.String())
	if e != nil {
		return out, e
	}
	defer db.Close()
	tx, e := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	for _, table := range []string{"role_action_field_views", "field_view_policy_audit_outbox", "field_view_policy_audit_deliveries", "mask_catalog_manifests", "mask_catalog_active"} {
		var exists int
		if e = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name=?", table).Scan(&exists); e != nil {
			return out, e
		}
		if exists > 0 {
			var count int
			if e = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+quoteIdentifier(table)).Scan(&count); e != nil {
				return out, e
			}
			if count > 0 {
				return out, fmt.Errorf("legacy active %s prevents coarse migration", table)
			}
		}
	}
	var fieldActions int
	if e = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM actions WHERE visibility_granting<>0").Scan(&fieldActions); e != nil {
		return out, e
	}
	if fieldActions > 0 {
		return out, fmt.Errorf("legacy active field actions prevent coarse migration")
	}
	for _, name := range legacyApplicationTables() {
		rows, e := tx.QueryContext(ctx, "SELECT * FROM "+quoteIdentifier(name))
		if e != nil {
			return out, fmt.Errorf("legacy schema is not the frozen Grant schema: %w", e)
		}
		cols, e := rows.Columns()
		if e != nil {
			rows.Close()
			return out, e
		}
		t := SnapshotTable{Name: name, Columns: cols, Rows: [][]any{}}
		for rows.Next() {
			values := make([]any, len(cols))
			targets := make([]any, len(cols))
			for i := range values {
				targets[i] = &values[i]
			}
			if e = rows.Scan(targets...); e != nil {
				rows.Close()
				return out, e
			}
			t.Rows = append(t.Rows, values)
		}
		if e = rows.Err(); e != nil {
			rows.Close()
			return out, e
		}
		rows.Close()
		sort.Slice(t.Rows, func(i, j int) bool {
			a, _ := canonicalJSON(t.Rows[i], "")
			b, _ := canonicalJSON(t.Rows[j], "")
			return a < b
		})
		t.Count = int64(len(t.Rows))
		t.Digest, e = tableDigest(t)
		if e != nil {
			return out, e
		}
		out.Tables = append(out.Tables, t)
	}
	out.Digest, e = snapshotDigest(out)
	return out, e
}
func (s *Store) TriggerBackup(ctx context.Context) error {
	snap, e := s.ExportSnapshot(ctx)
	if e != nil {
		return e
	}
	dir := s.cfg.Database.BackupDir
	if dir == "" {
		dir = filepath.Join(s.cfg.Database.DataDir, "backups")
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	name := "grant-" + time.Now().UTC().Format("20060102T150405.000000000Z") + "-" + requestID() + ".json"
	path := filepath.Join(dir, name)
	if e = WriteStoreSnapshot(path, snap); e != nil {
		return e
	}
	r := s.cfg.Database.Rhiza
	if r.ObjStoreProvider == "s3" {
		client, e := s.backupS3()
		if e != nil {
			return e
		}
		_, e = client.FPutObject(ctx, r.ObjStoreBucket, strings.Trim(r.ObjStorePrefix, "/")+"/grant-backups/"+name, path, minio.PutObjectOptions{ContentType: "application/json"})
		return e
	}
	return nil
}
func (s *Store) ListBackupsLocal(ctx context.Context) ([]BackupInfo, error) {
	dir := s.cfg.Database.BackupDir
	if dir == "" {
		dir = filepath.Join(s.cfg.Database.DataDir, "backups")
	}
	entries, e := os.ReadDir(dir)
	if os.IsNotExist(e) {
		return []BackupInfo{}, nil
	}
	if e != nil {
		return nil, e
	}
	out := []BackupInfo{}
	for _, v := range entries {
		if !v.IsDir() && strings.HasPrefix(v.Name(), "grant-") && strings.HasSuffix(v.Name(), ".json") {
			info, e := v.Info()
			if e != nil {
				return nil, e
			}
			n := uint64(info.Size())
			out = append(out, BackupInfo{Name: v.Name(), LastModified: info.ModTime().Unix(), Size: &n, Storage: "local"})
		}
	}
	return out, nil
}
func (s *Store) backupS3() (*minio.Client, error) {
	r := s.cfg.Database.Rhiza
	endpoint := r.ObjStoreEndpoint
	if endpoint == "" {
		endpoint = "s3.amazonaws.com"
	}
	secure := !r.ObjStoreInsecure
	if u, e := url.Parse(endpoint); e == nil && u.Host != "" {
		endpoint = u.Host
		secure = u.Scheme == "https"
	}
	return minio.New(endpoint, &minio.Options{Creds: credentials.NewStaticV4(r.ObjStoreAccessKey, r.ObjStoreSecretKey, r.ObjStoreSessionToken), Secure: secure, Region: r.ObjStoreRegion})
}
func (s *Store) ListBackupsS3(ctx context.Context) ([]BackupInfo, error) {
	r := s.cfg.Database.Rhiza
	if r.ObjStoreProvider != "s3" {
		return []BackupInfo{}, nil
	}
	client, e := s.backupS3()
	if e != nil {
		return nil, e
	}
	out := []BackupInfo{}
	for v := range client.ListObjects(ctx, r.ObjStoreBucket, minio.ListObjectsOptions{Prefix: strings.Trim(r.ObjStorePrefix, "/") + "/grant-backups/", Recursive: true}) {
		if v.Err != nil {
			return nil, v.Err
		}
		n := uint64(v.Size)
		out = append(out, BackupInfo{Name: v.Key, LastModified: v.LastModified.Unix(), Size: &n, Storage: "s3"})
	}
	return out, nil
}
func (s *Store) ListBackups(ctx context.Context) ([]BackupInfo, error) {
	local, e := s.ListBackupsLocal(ctx)
	if e != nil {
		return nil, e
	}
	r := s.cfg.Database.Rhiza
	if r.ObjStoreProvider == "" || r.ObjStoreProvider == "s3" {
		remote, e := s.ListBackupsS3(ctx)
		if e != nil {
			return nil, e
		}
		seen := map[string]bool{}
		for _, b := range local {
			seen[filepath.Base(b.Name)] = true
		}
		for _, b := range remote {
			if !seen[filepath.Base(b.Name)] {
				local = append(local, b)
			}
		}
	}
	return local, nil
}

var _ = io.EOF
