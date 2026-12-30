package grant

import "testing"

func TestProjectionRefreshRotatesProviderRevision(t *testing.T) {
	ctx, s := serviceFixture(t)
	lifecycleExec(t, ctx, s, "INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('revtest','Revision',1,'now','now')")
	seen := map[string]bool{}
	for range 3 {
		if _, err := s.store.RefreshProviderAuthzProjection(ctx, "revtest"); err != nil {
			t.Fatal(err)
		}
		rows, err := s.store.Query(ctx, ReadStrong, `SELECT json_extract(payload_json,'$.revision') AS revision
			FROM provider_authz_projection WHERE partition_id='revtest' AND entry_kind='provider_status'`)
		if err != nil || len(rows) != 1 {
			t.Fatalf("provider status rows=%d err=%v", len(rows), err)
		}
		revision, ok := rows[0]["revision"].(string)
		if !ok || revision == "" || seen[revision] {
			t.Fatal("missing, non-string or repeated revision")
		}
		seen[revision] = true
	}
}
