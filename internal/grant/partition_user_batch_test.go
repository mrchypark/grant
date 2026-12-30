package grant

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/partition"
)

func TestPartitionUserBatchMixed(t *testing.T) {
	ctx := t.Context()
	const provider, org, user = "docs", "org", "reader"
	cols := strings.Fields("partition_id entry_key entry_kind organization_id subject_type subject_id application_id action_id resource_type resource_id allow valid_from valid_until payload_json")
	rows := [][]any{
		{provider, "identity", "user_identity", "", "", "external", nil, "", "", "", int64(1), nil, nil, `{"userId":"reader","active":true}`},
		{provider, "org", "org_status", org, "", "", nil, "", "", "", int64(1), nil, nil, nil},
		{provider, "member", "org_membership", org, "", user, nil, "", "", "", int64(1), nil, nil, nil},
		{provider, "team", "group_membership", org, "team", user, nil, "", "", "", int64(1), nil, nil, nil},
		{provider, "pep", "pep_client", "", "service", "pep", nil, "", "", "", int64(1), nil, nil, `{"pepClientId":"pep","authorizationMode":"user","lifecycle":"active","policyRevision":7}`},
	}
	// Even actions require the direct role; odd ones require the shared role.
	for i := range 64 {
		action := fmt.Sprintf("docs.read%d", i)
		role := "direct"
		if i%2 != 0 {
			role = "shared"
		}
		rows = append(rows, []any{provider, action, "role_action", "", "", "", role, action, "", "", int64(1), nil, nil, nil})
	}
	base := len(rows)
	bind := func(kind, subject, id, role string, from, until any) {
		rows = append(rows, []any{provider, fmt.Sprintf("binding:%d", len(rows)), "role_binding", org, kind, subject, role, "", "doc", id, int64(1), from, until, nil})
	}
	const expired = "2000-01-01T00:00:00Z"
	bind("user", user, "mine", "direct", nil, expired)
	bind("user", user, "mine", "direct", nil, nil)
	bind("user", user, "expired", "direct", nil, expired)
	bind("user", user, "future", "direct", "2099-01-01T00:00:00Z", nil)
	bind("user", user, "invalid", "direct", "bad-time", nil)
	bind("user", "someone-else", "other", "direct", nil, nil)
	bind("group", "team", "team-doc", "shared", nil, nil)
	bind("group", "other-team", "private", "shared", nil, nil)
	bind("organization", org, "public", "shared", nil, nil)

	slot := uint64(42)
	revision := "initial"
	learner, err := newPartitionLearner(provider, func(context.Context) (partition.Snapshot, error) {
		status := []any{provider, "provider:docs", "provider_status", "", "normalized_v2", "", nil, "", "", "", int64(1), nil, nil, `{"revision":"` + revision + `"}`}
		return partition.Snapshot{SourceID: "mixed", Partition: provider, Table: AuthzProjectionTable, Slot: slot, Columns: cols, Rows: append([][]any{status}, rows...)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer learner.Close()
	if err := learner.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	jwks := newTestJWKS(t, "grant")
	verifier := NewJWKSVerifier(JWTConfig{JWKSURL: jwks.server.URL, Issuer: jwks.issuer, Audience: jwks.aud}, jwks.server.Client())
	pdp, err := NewPartitionPDP(learner, verifier, PartitionPDPConfig{PEPClientID: "pep", MaxStaleness: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	bearer := "Bearer " + jwks.sign(t, "external", "web", time.Now().Add(time.Hour))

	// Repeat the first two chunks, including negative results, across chunk
	// boundaries. The last 40 entries are new so the final chunk must run.
	ids := []string{"mine", "team-doc", "public", "expired", "future", "invalid", "other", "private", "missing"}
	checks := make([]ApplicationAuthorizationCheck, 1000)
	exact := make([]AuthorizationCheck, len(checks))
	want := make([]bool, len(checks))
	for i := range checks {
		j := i
		if i >= 480 {
			j -= 480
		}
		id := ids[j%len(ids)]
		kind := "doc"
		if j%7 == 0 {
			kind = "photo"
		}
		action := fmt.Sprintf("docs.read%d", j%64)
		resource := AuthorizationResource{ProviderID: provider, ResourceType: kind, ID: id}
		checks[i] = ApplicationAuthorizationCheck{Action: action, Resource: resource}
		exact[i] = AuthorizationCheck{Action: action, Resource: resource}
		want[i] = kind == "doc" && ((j%2 == 0 && id == "mine") || (j%2 != 0 && (id == "team-doc" || id == "public")))
	}
	for _, n := range []int{0, 1, 9, 10, 199, 200, 239, 240, 241, 479, 480, 481, 500, 999, 1000} {
		baseline, err := pdp.checkResourcesBatchPinned(ctx, user, org, exact[:n], &slotPin{})
		if err != nil {
			t.Fatal(err)
		}
		got, err := pdp.UserBatchCheck(ctx, bearer, org, provider, checks[:n])
		if err != nil || len(got.Results) != n || got.PEPPolicyRevision != 7 {
			t.Fatalf("n=%d results=%d revision=%d err=%v", n, len(got.Results), got.PEPPolicyRevision, err)
		}
		for i, d := range got.Results {
			if d.Allowed != want[i] || baseline[i] != want[i] || d.Reason != decisionReason(want[i]) {
				t.Fatalf("n=%d index=%d check=%+v got=%+v baseline=%v want=%v", n, i, checks[i], d, baseline[i], want[i])
			}
		}
	}
	if mask, err := pdp.checkUserBatchPinned(ctx, user, org, exact, &slotPin{set: true, slot: slot - 1}); !errors.Is(err, errProjectionSlotChanged) || mask != nil {
		t.Fatalf("slot mismatch returned %d decisions: %v", len(mask), err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if mask, err := pdp.checkUserBatchPinned(canceled, user, org, exact, &slotPin{}); err == nil || mask != nil {
		t.Fatalf("cancel returned %d decisions: %v", len(mask), err)
	}

	// Stage a revocation at the source without installing it locally yet.
	revision = "revoked"
	slot++
	rows = rows[:base]
	if got, err := pdp.UserBatchCheck(ctx, bearer, org, provider, checks); err != nil || len(got.Results) != len(checks) || !got.Results[1].Allowed {
		t.Fatalf("local pre-sync view returned %d decisions: %v", len(got.Results), err)
	}
	// Install after the last SQL chunk, when only the outer pin can detect
	// the swap. The retry must replace the entire mask, including duplicates.
	attempts := 0
	mask, err := runWithSlotPin(ctx, learner, pdp.cfg.MaxStaleness, func(pin *slotPin) ([]bool, error) {
		attempts++
		result, err := pdp.checkUserBatchPinned(ctx, user, org, exact, pin)
		if err != nil {
			return nil, err
		}
		if attempts == 1 {
			if !slices.Equal(result, want) {
				t.Fatal("unexpected pre-install mask")
			}
			if err := learner.Sync(ctx); err != nil {
				t.Fatal(err)
			}
		}
		return result, nil
	})
	if err != nil || attempts != 2 || len(mask) != len(checks) || slices.Contains(mask, true) {
		t.Fatalf("revocation during evaluation: attempts=%d results=%d err=%v", attempts, len(mask), err)
	}
	got, err := pdp.UserBatchCheck(ctx, bearer, org, provider, checks)
	if err != nil || len(got.Results) != len(checks) {
		t.Fatalf("revoked batch: %d results, %v", len(got.Results), err)
	}
	for i, d := range got.Results {
		if d.Allowed || d.Reason != "no_matching_binding" {
			t.Fatalf("revoked index %d: %+v", i, d)
		}
	}
}
