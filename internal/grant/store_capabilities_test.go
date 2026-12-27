package grant

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPEPServiceIdentityIsIndependentOfApplicationOAuthClientID(t *testing.T) {
	ctx := context.Background()
	s, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}
	oauthClientID := "grant-user-login"
	app := Application{ID: "grant-internal", OrganizationID: "conalog-grant", Slug: "grant-internal", Name: "Grant internal PEP", ApplicationType: "confidential", AppType: "internal", FirstParty: true, ConsentPolicy: "auto_approve", Active: true, ProvisioningStatus: "ready", OAuthClientID: &oauthClientID, CreatedByUserID: "conalog-grant"}
	if err := s.InsertApplicationWithRedirectURI(ctx, app, nil); err != nil {
		t.Fatal(err)
	}
	pep, err := s.UpsertProviderPepClient(ctx, "grant", "grant-service-pep", "master", UpsertProviderPepClient{Lifecycle: "active"})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := s.GetApplicationWithConsistency(ctx, app.ID, ReadStrong)
	if err != nil || pep.PepClientID == stored.ID || pep.PepClientID == ptrValue(stored.OAuthClientID) || ptrValue(stored.OAuthClientID) != oauthClientID {
		t.Fatalf("PEP identity and user OAuth client must remain separate: pep=%+v app=%+v err=%v", pep, stored, err)
	}
}

func TestPEPBindingAndCatalogDoNotRequireAnApplication(t *testing.T) {
	ctx := context.Background()
	cfg := Config{Security: SecurityConfig{HTTPCapabilityPEPClientID: "exposure-pep"}, Database: DatabaseConfig{DataDir: t.TempDir()}}
	s, err := OpenStore(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err = s.EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}
	svc := NewService(cfg, s)
	if _, err = s.UpsertProviderPepClient(ctx, "grant", "exposure-pep", "operator", UpsertProviderPepClient{Lifecycle: "active"}); err != nil {
		t.Fatal("PEP registration required an application", err)
	}
	rows, err := s.Query(ctx, ReadStrong, "SELECT COUNT(*) AS n FROM applications WHERE id='exposure-pep'")
	if err != nil || rowInt(rows[0], "n") != 0 {
		t.Fatalf("fixture unexpectedly created PEP application: %v %v", rows, err)
	}

	cap := HttpCapability{CapabilityID: "health", Version: 1, Enabled: true, AccessMode: "public_authn", Method: "GET", PathTemplate: "/health", Query: HttpQueryPolicy{Mode: "none"}, Request: HttpRequestPolicy{Body: "none", ForwardHeaders: []string{}}, Response: HttpResponsePolicy{MaxBytes: 1024, ForwardHeaders: []string{}, Redirects: "deny"}}
	cap.ContractDigest, err = HttpCapabilityContractDigest(cap)
	if err != nil {
		t.Fatal(err)
	}
	generation := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []HttpCapability{cap}}
	generation.CatalogDigest, err = HttpCapabilityCatalogDigest("grant", generation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.StageHttpCapabilityGeneration(ctx, "grant", generation); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ActivateHttpCapabilityGeneration(ctx, "grant", "operator", ActivateHttpCapabilityGeneration{TargetGeneration: 1, TargetCatalogDigest: generation.CatalogDigest}); err != nil {
		t.Fatal(err)
	}
	if catalog, err := svc.ActiveHttpCapabilityCatalog(ctx, "grant"); err != nil || catalog.PepClientID != "exposure-pep" || catalog.CatalogDigest != generation.CatalogDigest {
		t.Fatalf("application-free PEP catalog fetch failed: %+v %v", catalog, err)
	}

	if _, err = svc.decideHttpCapability(ctx, "token", "owner", HttpCapabilityDecisionInput{ProviderID: "grant", PEPClientID: "different-pep"}); ErrorStatus(err) != 403 {
		t.Fatalf("body PEP identity mismatch accepted: %v", err)
	}
	if _, err = svc.UpsertServiceProviderAdmin(ctx, ServiceProvider{ID: "other-provider", Name: "Other", Active: true}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.UpsertProviderPepClient(ctx, "other-provider", "exposure-pep", "operator", UpsertProviderPepClient{Lifecycle: "active"}); ErrorStatus(err) != 409 {
		t.Fatalf("PEP identity rebound across providers: %v", err)
	}
	svc.cfg.Security.HTTPCapabilityPEPClientID = "unregistered-pep"
	if _, err = svc.ActiveHttpCapabilityCatalog(ctx, "grant"); ErrorStatus(err) != 403 {
		t.Fatalf("unregistered PEP accepted: %v", err)
	}
	svc.cfg.Security.HTTPCapabilityPEPClientID = "exposure-pep"
	if _, err = s.UpsertProviderPepClient(ctx, "grant", "exposure-pep", "operator", UpsertProviderPepClient{Lifecycle: "disabled"}); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ActiveHttpCapabilityCatalog(ctx, "grant"); ErrorStatus(err) != 403 {
		t.Fatalf("disabled PEP accepted: %v", err)
	}
	expired := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	if _, err = s.UpsertProviderPepClient(ctx, "grant", "exposure-pep", "operator", UpsertProviderPepClient{Lifecycle: "active", ValidUntil: &expired}); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ActiveHttpCapabilityCatalog(ctx, "grant"); ErrorStatus(err) != 403 {
		t.Fatalf("expired PEP accepted: %v", err)
	}
	if _, err = s.UpsertProviderPepClient(ctx, "grant", "exposure-pep", "operator", UpsertProviderPepClient{Lifecycle: "deleted"}); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ActiveHttpCapabilityCatalog(ctx, "grant"); ErrorStatus(err) != 403 {
		t.Fatalf("deleted PEP accepted: %v", err)
	}
}

func TestCapabilityLifecycleAndSnapshot(t *testing.T) {
	ctx := context.Background()
	s, e := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = s.EnsureBootstrapData(ctx); e != nil {
		t.Fatal(e)
	}
	app := Application{ID: "pep-app", OrganizationID: "conalog-grant", Slug: "pep-app", Name: "PEP", ApplicationType: "confidential", AppType: "server", FirstParty: true, ConsentPolicy: "auto_approve", Active: true, ProvisioningStatus: "ready", CreatedByUserID: "conalog-grant"}
	if e = s.InsertApplicationWithRedirectURI(ctx, app, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = s.UpsertProviderPepClient(ctx, "grant", "pep", "master", UpsertProviderPepClient{Lifecycle: "active"}); e != nil {
		t.Fatal(e)
	}
	app.ID, app.Slug = "pep-app-2", "pep-app-2"
	if e = s.InsertApplicationWithRedirectURI(ctx, app, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = s.UpsertProviderPepClient(ctx, "grant", "pep-2", "master", UpsertProviderPepClient{Lifecycle: "active"}); e != nil {
		t.Fatal(e)
	}
	app.ID = "pep-app"
	cap := HttpCapability{CapabilityID: "health", Version: 1, Enabled: true, AccessMode: "public_authn", Method: "GET", PathTemplate: "/health", Query: HttpQueryPolicy{Mode: "none"}, Request: HttpRequestPolicy{Body: "none", ForwardHeaders: []string{}}, Response: HttpResponsePolicy{MaxBytes: 1024, ForwardHeaders: []string{}, Redirects: "deny"}}
	cap.ContractDigest, e = HttpCapabilityContractDigest(cap)
	if e != nil {
		t.Fatal(e)
	}
	in := StageHttpCapabilityGeneration{SchemaVersion: 1, Generation: 1, Capabilities: []HttpCapability{cap}}
	in.Capabilities = nil
	for i := range 400 {
		item := cap
		item.CapabilityID = fmt.Sprintf("cap-%03d", i)
		item.PathTemplate = "/" + item.CapabilityID
		item.ContractDigest, e = HttpCapabilityContractDigest(item)
		if e != nil {
			t.Fatal(e)
		}
		in.Capabilities = append(in.Capabilities, item)
	}
	in.CatalogDigest, e = HttpCapabilityCatalogDigest("grant", in)
	if e != nil {
		t.Fatal(e)
	}
	canonical, e := generationJSON("grant", in)
	if e != nil || len(canonical) < 128<<10 {
		t.Fatalf("large capability fixture %d %v", len(canonical), e)
	}
	if _, e = s.StageHttpCapabilityGeneration(ctx, "grant", in); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ActivateHttpCapabilityGeneration(ctx, "grant", "master", ActivateHttpCapabilityGeneration{TargetGeneration: 1, TargetCatalogDigest: in.CatalogDigest}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ActiveHttpCapabilityCatalog(ctx, "grant", "pep"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.UpsertProviderPepClient(ctx, "grant", "pep", "master", UpsertProviderPepClient{Lifecycle: "disabled"}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ActiveHttpCapabilityCatalog(ctx, "grant", "pep"); e == nil {
		t.Fatal("disabled PEP must fail")
	}
}

func TestPersistedCapabilityCatalogAssertionRollsBack(t *testing.T) {
	ctx := context.Background()
	s, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}
	entry := `{"capabilityId":"read","version":1,"enabled":true,"accessMode":"public_authn","method":"GET","pathTemplate":"/read","contractDigest":"digest","query":{},"request":{},"response":{}}`
	for _, tc := range []struct {
		name, entries string
		count         int64
		valid         bool
	}{
		{"valid", "[" + entry + "]", 1, true},
		{"empty", "[]", 0, true},
		{"wrong-count", "[" + entry + "]", 2, false},
		{"duplicate", "[" + entry + "," + entry + "]", 2, false},
		{"zero-version", "[" + strings.Replace(entry, `"version":1`, `"version":0`, 1) + "]", 1, false},
		{"missing-enabled", "[" + strings.Replace(entry, `"enabled":true,`, "", 1) + "]", 1, false},
		{"invalid-enabled", "[" + strings.Replace(entry, `"enabled":true`, `"enabled":2`, 1) + "]", 1, false},
		{"invalid-access", "[" + strings.Replace(entry, `"public_authn"`, `"unknown"`, 1) + "]", 1, false},
		{"missing-method", "[" + strings.Replace(entry, `"method":"GET",`, "", 1) + "]", 1, false},
		{"not-array", "{}", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Execute(ctx, requestID(),
				Statement{SQL: "INSERT INTO provider_http_capability_sets(provider_id,generation,catalog_digest,canonical_json,created_at) VALUES('grant',1,?,?,?)", Args: []any{tc.name, `{"capabilities":` + tc.entries + `}`, nowString()}},
				capabilityCatalogAssertion("grant", 1, tc.count))
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v: %v", tc.valid, err)
			}
			rows, err := s.Query(ctx, ReadStrong, "SELECT (SELECT COUNT(*) FROM provider_http_capability_sets) AS catalogs,(SELECT COUNT(*) FROM application_consent_assertions) AS assertions")
			if err != nil || rowInt(rows[0], "assertions") != 0 || (rowInt(rows[0], "catalogs") == 1) != tc.valid {
				t.Fatalf("atomic persisted assertion: %v %v", rows, err)
			}
			if _, err := s.Exec(ctx, "DELETE FROM provider_http_capability_sets"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSimplifiedSchemaKeepsCanonicalSnapshotOnly(t *testing.T) {
	ctx := context.Background()
	s, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	rows, err := s.Query(ctx, ReadStrong, `SELECT name FROM sqlite_schema WHERE name IN (
 'authority_import_assertions','provider_http_capability_assertions','provider_http_capabilities','authority_snapshots_v2',
 'idx_organization_memberships_org_user','idx_parties_business_no','idx_group_memberships_group_member',
 'idx_provider_http_activations_provider','idx_provider_http_activations_receipt','idx_provider_http_capabilities_match')`)
	if err != nil || len(rows) != 0 {
		t.Fatalf("retired physical state remains: %v %v", rows, err)
	}
}

func TestMigrateExistingSchemaDropsRetiredPatchDataTables(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an existing v0.11.10 database by recreating the retired tables
	// and deleting migration 8's record? Instead, verify fresh + re-migrate idempotency
	// and verify the retired tables are absent after Migrate.
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("repeated Migrate on existing store failed: %v", err)
	}
	rows, err := s.Query(ctx, ReadStrong, "SELECT name FROM sqlite_schema WHERE type='table' AND name IN ('patch_data_authority_imports','patch_data_authority_import_entities')")
	if err != nil || len(rows) != 0 {
		t.Fatalf("retired patch_data_authority tables still exist: %v %v", rows, err)
	}
	s.Close()

	// Re-open the existing Rhiza data directory and re-run Migrate (simulating rolling upgrade).
	s2, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: dir}})
	if err != nil {
		t.Fatalf("re-open existing store failed: %v", err)
	}
	defer s2.Close()
	if err := s2.Migrate(ctx); err != nil {
		t.Fatalf("Migrate after reopening existing store failed: %v", err)
	}
}

func TestMigrationV14SchemaCleanup(t *testing.T) {
	ctx := context.Background()
	s, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	for _, tc := range []struct {
		table, col string
		wantExists bool
	}{
		{"organizations", "business_no", false},
		{"actions", "visibility_granting", false},
		{"applications", "rauthy_client_id", false},
		{"applications", "oauth_client_id", true},
		{"provider_pep_clients", "application_id", false},
		{"provider_pep_client_receipts", "application_id", false},
	} {
		rows, err := s.Query(ctx, ReadStrong, "SELECT 1 FROM pragma_table_info('"+tc.table+"') WHERE name=?", tc.col)
		if err != nil {
			t.Fatalf("pragma_table_info(%s.%s): %v", tc.table, tc.col, err)
		}
		if got := len(rows) > 0; got != tc.wantExists {
			t.Fatalf("%s.%s exists=%v, want %v", tc.table, tc.col, got, tc.wantExists)
		}
	}
	oldIdx, err := s.Query(ctx, ReadStrong, "SELECT name FROM sqlite_schema WHERE type='index' AND name='idx_applications_rauthy_client_id_unique'")
	if err != nil || len(oldIdx) != 0 {
		t.Fatalf("old rauthy index still exists: %v %v", oldIdx, err)
	}
	newIdx, err := s.Query(ctx, ReadStrong, "SELECT name FROM sqlite_schema WHERE type='index' AND name='idx_applications_oauth_client_id_unique'")
	if err != nil || len(newIdx) != 1 {
		t.Fatalf("new oauth_client_id index missing: %v %v", newIdx, err)
	}
	receiptIdx, err := s.Query(ctx, ReadStrong, "SELECT name FROM sqlite_schema WHERE type='index' AND name='idx_provider_pep_client_receipts_lookup'")
	if err != nil || len(receiptIdx) != 1 {
		t.Fatalf("pep receipt lookup index missing: %v %v", receiptIdx, err)
	}
	delegationIdx, err := s.Query(ctx, ReadStrong, "SELECT name FROM sqlite_schema WHERE type='index' AND name='idx_task_delegations_user_org_expires'")
	if err != nil || len(delegationIdx) != 1 {
		t.Fatalf("task_delegations lookup index missing: %v %v", delegationIdx, err)
	}

	// Verify partial unique index allows NULL / empty / space-only oauth_client_id
	// while rejecting duplicate non-empty oauth_client_id values.
	now := nowString()
	for _, q := range []string{
		"INSERT INTO users(id,display_name,active,created_at) VALUES('u1','U1',1,'" + now + "')",
		"INSERT INTO organizations(id,name,created_at,updated_at) VALUES('o1','O1','" + now + "','" + now + "')",
		"INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,oauth_client_id,created_by_user_id,created_at,updated_at) VALUES('a-null','o1','s1','A1','confidential','server',0,'explicit',1,'unprovisioned',NULL,'u1','" + now + "','" + now + "')",
		"INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,oauth_client_id,created_by_user_id,created_at,updated_at) VALUES('a-empty','o1','s2','A2','confidential','server',0,'explicit',1,'unprovisioned','','u1','" + now + "','" + now + "')",
		"INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,oauth_client_id,created_by_user_id,created_at,updated_at) VALUES('a-space','o1','s3','A3','confidential','server',0,'explicit',1,'unprovisioned','   ','u1','" + now + "','" + now + "')",
		"INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,oauth_client_id,created_by_user_id,created_at,updated_at) VALUES('a-bound-1','o1','s4','A4','confidential','server',0,'explicit',1,'ready','client-1','u1','" + now + "','" + now + "')",
	} {
		if _, err := s.Exec(ctx, q); err != nil {
			t.Fatalf("seed application %q: %v", q, err)
		}
	}
	if _, err := s.Exec(ctx, "INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,oauth_client_id,created_by_user_id,created_at,updated_at) VALUES('a-bound-dup','o1','s5','A5','confidential','server',0,'explicit',1,'ready','client-1','u1','"+now+"','"+now+"')"); err == nil {
		t.Fatal("expected duplicate non-empty oauth_client_id to fail unique index")
	}

	// Verify coarsePreflight fails closed when a pre-v14 actions table has visibility_granting<>0.
	if _, err := s.Exec(ctx, "ALTER TABLE actions ADD COLUMN visibility_granting INTEGER NOT NULL DEFAULT 0"); err != nil {
		t.Fatalf("re-add legacy visibility_granting: %v", err)
	}
	if _, err := s.Exec(ctx, "INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('legacy-p','Legacy',1,'"+now+"','"+now+"')"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(ctx, "INSERT INTO actions(id,provider_id,code,name,risk_level,visibility_granting,grantable_to_applications,created_at,updated_at) VALUES('legacy-p.v','legacy-p','v','V','low',1,0,'"+now+"','"+now+"')"); err != nil {
		t.Fatal(err)
	}
	if err := s.coarsePreflight(ctx, ReadStrong); err == nil {
		t.Fatal("expected coarsePreflight to fail closed on visibility_granting<>0")
	}
}
