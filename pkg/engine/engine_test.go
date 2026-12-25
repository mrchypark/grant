package engine_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/mrchypark/grant/pkg/engine"
	"github.com/mrchypark/grant/pkg/pdp"
)

func TestEmbeddedEngineAndPartitionPDPIntegration(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.Open(ctx, engine.Config{
		Security: engine.SecurityConfig{BootstrapUserID: "owner"},
		Database: engine.DatabaseConfig{
			DataDir:                t.TempDir(),
			DefaultReadConsistency: engine.ReadStrong,
		},
	})
	if err != nil {
		t.Fatalf("engine.Open: %v", err)
	}
	defer func() {
		if err := eng.Close(); err != nil {
			t.Errorf("first Close: %v", err)
		}
		if err := eng.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
	}()

	if err := eng.Bootstrap(ctx); err != nil {
		t.Fatalf("engine.Bootstrap: %v", err)
	}
	if engine.ManagedModeRequested() {
		t.Fatal("expected ManagedModeRequested() == false in local test")
	}
	if st := eng.StorageStatus(); !st.Ready || st.RuntimeMode != "embedded" {
		t.Fatalf("unexpected StorageStatus: %+v", st)
	}
	if h := eng.Health(ctx); h.Status != "ok" || !h.ReadReady || !h.WriteReady {
		t.Fatalf("unexpected Health: %+v", h)
	}

	// Verify built-in owner permission via CheckAuthorization & CheckAuthorizations.
	ownerSub := engine.AuthorizationSubject{SubjectType: engine.RoleBindingSubjectTypeUser, ID: "owner", OrganizationID: "owner"}
	orgRes := engine.AuthorizationResource{ProviderID: "grant", ResourceType: "organization", ID: "owner"}
	decision, err := eng.CheckAuthorization(ctx, ownerSub, "organization.group.manage", orgRes, engine.ReadStrong)
	if err != nil || !decision.Allowed {
		t.Fatalf("CheckAuthorization: decision=%+v err=%v", decision, err)
	}
	batch, err := eng.CheckAuthorizations(ctx, []engine.AuthorizationCheck{
		{Subject: ownerSub, Action: "organization.group.manage", Resource: orgRes},
		{Subject: ownerSub, Action: "nonexistent.action", Resource: orgRes},
	}, engine.ReadStrong)
	if err != nil || len(batch) != 2 || !batch[0].Allowed || batch[1].Allowed {
		t.Fatalf("CheckAuthorizations: batch=%+v err=%v", batch, err)
	}

	// Manage provider, action, role, and role bindings exclusively via curated Engine APIs.
	if _, err := eng.UpsertServiceProviderAdmin(ctx, engine.ServiceProvider{
		ID: "docs", Name: "Docs", Active: true,
	}); err != nil {
		t.Fatalf("UpsertServiceProviderAdmin: %v", err)
	}
	if _, err := eng.CreateProviderAction(ctx, "docs", engine.Action{
		ID: "docs.read", ProviderID: "docs", Code: "read", Name: "Read", RiskLevel: engine.ActionRiskLevelLow,
	}); err != nil {
		t.Fatalf("CreateProviderAction: %v", err)
	}
	if _, err := eng.CreateRoleAuthorized(ctx, "owner", "owner", engine.CreateRoleInput{
		ID: "r-docs", Code: "r-docs", Name: "Docs Reader",
	}); err != nil {
		t.Fatalf("CreateRoleAuthorized: %v", err)
	}
	if _, err := eng.ReplaceRoleActionsAuthorized(ctx, "owner", "owner", "r-docs", []string{"docs.read"}); err != nil {
		t.Fatalf("ReplaceRoleActionsAuthorized: %v", err)
	}
	if _, err := eng.CreateRoleBindingAuthorized(ctx, "owner", "owner", engine.CreateRoleBindingInput{
		ID:                    "b-docs-1",
		SubjectType:           engine.RoleBindingSubjectTypeUser,
		SubjectID:             "owner",
		SubjectOrganizationID: "owner",
		ProviderID:            "docs",
		ResourceType:          "file",
		ResourceID:            "doc-1",
		RoleID:                "r-docs",
		State:                 engine.RoleBindingStateActive,
	}); err != nil {
		t.Fatalf("CreateRoleBindingAuthorized(doc-1): %v", err)
	}
	if _, err := eng.CreateRoleBindingAuthorized(ctx, "owner", "owner", engine.CreateRoleBindingInput{
		ID:                    "b-docs-2",
		SubjectType:           engine.RoleBindingSubjectTypeUser,
		SubjectID:             "owner",
		SubjectOrganizationID: "owner",
		ProviderID:            "docs",
		ResourceType:          "file",
		ResourceID:            "doc-2",
		RoleID:                "r-docs",
		State:                 engine.RoleBindingStateActive,
	}); err != nil {
		t.Fatalf("CreateRoleBindingAuthorized(doc-2): %v", err)
	}

	// Verify LookupResources cursor pagination.
	limit := 1
	page1, err := eng.LookupResources(ctx, ownerSub, "docs", "file", "docs.read", &limit, nil, engine.ReadStrong)
	if err != nil || len(page1.ResourceIDs) != 1 || page1.NextCursor == "" {
		t.Fatalf("LookupResources page1: %+v err=%v", page1, err)
	}
	cursor := page1.NextCursor
	page2, err := eng.LookupResources(ctx, ownerSub, "docs", "file", "docs.read", &limit, &cursor, engine.ReadStrong)
	if err != nil || len(page2.ResourceIDs) != 1 || page2.ResourceIDs[0] == page1.ResourceIDs[0] {
		t.Fatalf("LookupResources page2: %+v err=%v", page2, err)
	}

	// Failed NewPartitionTokenRegistry calls must NOT mutate feedStore or block ConfigurePartitionFeedCache.
	if _, err := eng.NewPartitionTokenRegistry(map[string]string{}); err == nil {
		t.Fatal("expected error for empty registry")
	}
	if _, err := eng.NewPartitionTokenRegistry(map[string]string{"docs": "short"}); err == nil {
		t.Fatal("expected error for short token")
	}

	// Configure DiskCache after failed registry calls must still succeed.
	if err := eng.ConfigurePartitionFeedCache(t.TempDir(), 8<<20); err != nil {
		t.Fatalf("ConfigurePartitionFeedCache after failed NewPartitionTokenRegistry: %v", err)
	}

	const feedToken = "engine-to-pdp-feed-token-0123456789ab"
	reg, err := eng.NewPartitionTokenRegistry(map[string]string{"docs": feedToken})
	if err != nil {
		t.Fatalf("NewPartitionTokenRegistry: %v", err)
	}

	// Concurrent Update calls must be race-free.
	var updWG sync.WaitGroup
	for i := range 4 {
		updWG.Add(1)
		go func(idx int) {
			defer updWG.Done()
			m := map[string]string{"docs": feedToken}
			if idx%2 == 0 {
				m["other"] = "other-provider-token-at-least-32-bytes"
			}
			_, _ = reg.Update(m)
		}(i)
	}
	updWG.Wait()
	if _, err := reg.Update(map[string]string{"docs": feedToken}); err != nil {
		t.Fatalf("reg.Update restore: %v", err)
	}

	// Configuring feed cache after registry initialization must return an error.
	if err := eng.ConfigurePartitionFeedCache(t.TempDir(), 8<<20); err == nil {
		t.Fatal("expected error when configuring feed cache after NewPartitionTokenRegistry")
	}

	srv := httptest.NewServer(reg.Handler())
	defer srv.Close()

	learner, err := pdp.Open(pdp.Config{
		Endpoint:   srv.URL + "/partition",
		Token:      feedToken,
		ProviderID: "docs",
	})
	if err != nil {
		t.Fatalf("pdp.Open: %v", err)
	}
	defer learner.Close()
	if err := learner.Sync(ctx); err != nil {
		t.Fatalf("learner.Sync: %v", err)
	}

	allowed, _, err := learner.CheckProjectionPermission(ctx, pdp.CheckRequest{
		OrganizationID: "owner",
		SubjectType:    "user",
		SubjectID:      "owner",
		ActionID:       "docs.read",
		ResourceType:   "file",
		ResourceID:     "doc-1",
	})
	if err != nil || !allowed {
		t.Fatalf("pkg/pdp check against pkg/engine feed failed: allowed=%v err=%v", allowed, err)
	}

	// Delete role binding via curated Engine API and verify revocation propagates to pkg/pdp.
	if err := eng.DeleteRoleBindingAuthorized(ctx, "owner", "owner", "b-docs-1"); err != nil {
		t.Fatalf("DeleteRoleBindingAuthorized: %v", err)
	}
	if err := learner.Sync(ctx); err != nil {
		t.Fatalf("post-revoke Sync: %v", err)
	}
	allowed, _, err = learner.CheckProjectionPermission(ctx, pdp.CheckRequest{
		OrganizationID: "owner",
		SubjectType:    "user",
		SubjectID:      "owner",
		ActionID:       "docs.read",
		ResourceType:   "file",
		ResourceID:     "doc-1",
	})
	if err != nil || allowed {
		t.Fatalf("expected doc-1 denied after DeleteRoleBindingAuthorized, got allowed=%v err=%v", allowed, err)
	}

	// Verify ErrorStatus maps service errors accurately.
	if _, err := eng.CreateRoleAuthorized(ctx, "owner", "owner", engine.CreateRoleInput{
		ID: "role-system-illegal", Code: "bad", Name: "Bad",
	}); engine.ErrorStatus(err) != http.StatusBadRequest {
		t.Fatalf("expected 400 for reserved role prefix, got status=%d err=%v", engine.ErrorStatus(err), err)
	}

	// Nil and zero-value Engine methods fail safely without panicking.
	var nilEng *engine.Engine
	if nilEng.Health(ctx).Status != "unavailable" || nilEng.StorageStatus().Ready || nilEng.Close() != nil {
		t.Fatal("nil Engine returned unexpected status")
	}
	if _, err := (&engine.Engine{}).CheckAuthorization(ctx, ownerSub, "docs.read", orgRes, engine.ReadStrong); engine.ErrorStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("zero Engine.CheckAuthorization status=%d err=%v", engine.ErrorStatus(err), err)
	}
}
