package grant

import (
	"context"
	"testing"

	"github.com/mrchypark/rhiza"
)

// v0.29.0 (ec2f697) shipped exactly the first 15 ledger entries. Create a
// populated on-disk database without V16, then use the normal startup path.
func TestAgreementProjectionUpgradeV0290(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := rhiza.Open(ctx, rhiza.Config{DataDir: dir, NodeID: "grant-1", ClusterID: "grant"})
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
		}()
		if err := db.Migrate(ctx, grantSchemaMigrations()[:15]); err != nil {
			t.Fatal(err)
		}
		legacy := &Store{db: db}
		// WaitForManagedReady skips migration when this check succeeds.
		if err := legacy.VerifySchema(ctx); err != errSchemaIncomplete {
			t.Fatalf("V15 must trigger managed migration, got %v", err)
		}
		if _, err := legacy.Exec(ctx, `INSERT INTO provider_authz_projection(partition_id,entry_key,entry_kind,subject_type,application_id,allow,payload_json) VALUES
			('p','provider:p','provider_status','normalized_v2',NULL,1,'{"name":"Provider"}'),
			('p','binding:b','role_binding','organization','r',1,'{"agreementId":"c\u0031"}'),
			('p','role_action:["r","a"]','role_action',NULL,'r',1,NULL)`); err != nil {
			t.Fatal(err)
		}
		if _, err := legacy.Exec(ctx, `INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,agreement_id,state,created_by_user_id,created_at,updated_at)
			VALUES('live','organization','o','o','p','organization','o','r','other','active','u','t','t')`); err != nil {
			t.Fatal(err)
		}
	}()
	for i := range 2 {
		func() {
			s, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: dir}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}()
			check := func(q string, want int) {
				t.Helper()
				rows, err := s.Query(ctx, ReadStrong, q)
				if err != nil || len(rows) != want {
					t.Fatalf("open %d: %s: rows=%d want=%d err=%v", i, q, len(rows), want, err)
				}
			}
			check("SELECT name FROM sqlite_schema WHERE type='index' AND name IN ('idx_pap_kind_partition_role','idx_pap_agreement','idx_role_bindings_active_agreement')", 3)
			check("SELECT id FROM role_bindings WHERE state='active' AND agreement_id='other'", 1)
			if i == 0 {
				check("SELECT entry_key FROM provider_authz_projection WHERE partition_id='p'", 3)
				check("SELECT entry_key FROM provider_authz_projection WHERE entry_kind='role_binding' AND json_extract(payload_json,'$.agreementId')='c1'", 1)
				if err := s.Transaction(ctx, agreementProjectionStatements("c1", AgreementStatusTerminated)); err != nil {
					t.Fatal(err)
				}
			}
			check("SELECT entry_key FROM provider_authz_projection WHERE partition_id='p'", 1)
			check("SELECT partition_id FROM provider_authz_projection WHERE entry_kind='provider_status' AND json_extract(payload_json,'$.revision') IS NOT NULL", 1)
		}()
	}
}
