package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/grant/internal/grant"
)

func TestDelegationAndGRPCAdminReadEndpointsHTTP(t *testing.T) {
	s, store := managementTestServerWithStore(t)

	// 1. Delegation client list: non-master rejected (401), empty master returns [], invalid limit returns 400.
	lifecycleCall(t, s, "GET", "/api/v1/admin/delegation-clients", "", "owner", false, 401)
	w := lifecycleCall(t, s, "GET", "/api/v1/admin/delegation-clients", "", "", true, 200)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("expected [], got %q", w.Body.String())
	}
	lifecycleCall(t, s, "GET", "/api/v1/admin/delegation-clients?limit=0", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/api/v1/admin/delegation-clients?limit=201", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/api/v1/admin/delegation-clients?limit=1&limit=2", "", "", true, 400)

	// 2. Org user task delegations list: empty returns [], invalid limit returns 400.
	w = lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/delegations", "", "owner", false, 200)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("expected [], got %q", w.Body.String())
	}
	lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/delegations?limit=0", "", "owner", false, 400)

	// Seed 2 delegation_clients rows, 3 task_delegations rows for owner (two sharing expires_at to test tie-breaker
	// plus one earlier expires_at to test distinct-timestamp keyset seek), and 1 row for another user in the same org.
	exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	earlierExp := exp.Add(-time.Minute)
	if _, err := store.Exec(t.Context(), `INSERT INTO delegation_clients(id,issuer,client_id,organization_id,application_id,provider_id,audience,revoked)
 VALUES('reg-1','https://idp.example','worker-1','owner','app-1','grant','svc-aud',0),
 ('reg-2','https://idp.example','worker-2','owner','app-1','grant','svc-aud',0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec(t.Context(), `INSERT INTO task_delegations(id,registration_id,user_id,organization_id,grant_id,permissions,expires_at,revoked)
 VALUES('del-0','reg-1','owner','owner','grant-1','[{"action":"grant.read","resource":{"provider":"grant","type":"item","id":"i0"}}]',?,0),
 ('del-1','reg-1','owner','owner','grant-1','[{"action":"grant.read","resource":{"provider":"grant","type":"item","id":"i1"}}]',?,0),
 ('del-2','reg-1','owner','owner','grant-1','[{"action":"grant.read","resource":{"provider":"grant","type":"item","id":"i2"}}]',?,0),
 ('del-other','reg-1','other-user','owner','grant-2','[{"action":"grant.read","resource":{"provider":"grant","type":"item","id":"i3"}}]',?,0)`, earlierExp.Unix(), exp.Unix(), exp.Unix(), exp.Unix()); err != nil {
		t.Fatal(err)
	}

	// Keyset pagination & query validation on delegation-clients.
	w = lifecycleCall(t, s, "GET", "/api/v1/admin/delegation-clients?limit=1", "", "", true, 200)
	var clients []grant.DelegationClientRecord
	if err := json.Unmarshal(w.Body.Bytes(), &clients); err != nil || len(clients) != 1 || clients[0].RegistrationID != "reg-1" || clients[0].Revoked {
		t.Fatalf("unexpected page 1 delegation clients: %+v err=%v", clients, err)
	}
	w = lifecycleCall(t, s, "GET", "/api/v1/admin/delegation-clients?afterId=reg-1&limit=10", "", "", true, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &clients); err != nil || len(clients) != 1 || clients[0].RegistrationID != "reg-2" {
		t.Fatalf("unexpected page 2 delegation clients: %+v err=%v", clients, err)
	}
	lifecycleCall(t, s, "GET", "/api/v1/admin/delegation-clients?afterId=", "", "", true, 400)
	lifecycleCall(t, s, "GET", "/api/v1/admin/delegation-clients?afterId=a&afterId=b", "", "", true, 400)

	// Keyset pagination, tie-breaking, distinct expires_at seek, user isolation, and cursor validation on task delegations.
	w = lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/delegations?limit=1", "", "owner", false, 200)
	var tasks []grant.TaskDelegationRecord
	if err := json.Unmarshal(w.Body.Bytes(), &tasks); err != nil || len(tasks) != 1 || tasks[0].DelegationID != "del-2" || tasks[0].Revoked || len(tasks[0].Permissions) != 1 || tasks[0].ExpiresAt != exp.Format(time.RFC3339) {
		t.Fatalf("unexpected page 1 task delegations: %+v err=%v", tasks, err)
	}
	cursor := fmt.Sprintf("%d:del-2", exp.Unix())
	w = lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/delegations?cursor="+cursor+"&limit=1", "", "owner", false, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &tasks); err != nil || len(tasks) != 1 || tasks[0].DelegationID != "del-1" {
		t.Fatalf("unexpected page 2 task delegations (same expires_at tie-break): %+v err=%v", tasks, err)
	}
	cursor2 := fmt.Sprintf("%d:del-1", exp.Unix())
	w = lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/delegations?cursor="+cursor2+"&limit=10", "", "owner", false, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &tasks); err != nil || len(tasks) != 1 || tasks[0].DelegationID != "del-0" || tasks[0].ExpiresAt != earlierExp.Format(time.RFC3339) {
		t.Fatalf("unexpected page 3 task delegations (earlier expires_at, must exclude other-user): %+v err=%v", tasks, err)
	}
	lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/delegations?cursor=", "", "owner", false, 400)
	lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/delegations?cursor=bad", "", "owner", false, 400)
	lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/delegations?cursor=-1:del-1", "", "owner", false, 400)
	lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/delegations?cursor=1:a&cursor=1:b", "", "owner", false, 400)

	// Revoke via DELETE and verify revoked=true is reflected in GET.
	lifecycleCall(t, s, "DELETE", "/api/v1/orgs/owner/delegations/del-1", "", "owner", false, 204)
	lifecycleCall(t, s, "DELETE", "/api/v1/admin/delegation-clients/reg-1", "", "", true, 204)
	w = lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/delegations?cursor="+cursor+"&limit=1", "", "owner", false, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &tasks); err != nil || len(tasks) != 1 || tasks[0].DelegationID != "del-1" || !tasks[0].Revoked {
		t.Fatalf("expected revoked task delegation: %+v err=%v", tasks, err)
	}
	w = lifecycleCall(t, s, "GET", "/api/v1/admin/delegation-clients?limit=1", "", "", true, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &clients); err != nil || len(clients) != 1 || !clients[0].Revoked {
		t.Fatalf("expected revoked delegation client: %+v err=%v", clients, err)
	}

	// 3. gRPC capability active admin read: non-master 401, missing provider 404, inactive catalog 404, active catalog 200.
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/grpc-svc/grpc-capability-active", "", "owner", false, 401)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/missing/grpc-capability-active", "", "", true, 404)

	lifecycleCall(t, s, "POST", "/api/v1/admin/providers", `{"id":"grpc-svc","name":"gRPC Service","active":true}`, "", true, 201)
	lifecycleCall(t, s, "POST", "/api/v1/admin/providers/grpc-svc/actions", `{"id":"grpc-svc.item.get","code":"item.get","name":"Get item","riskLevel":"low","grantableToApplications":true}`, "", true, 201)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/grpc-svc/grpc-capability-active", "", "", true, 404)

	cap := grant.GRPCCapability{
		CapabilityID:     "item.get",
		Version:          1,
		Enabled:          true,
		FullMethod:       "/example.ItemService/Get",
		DescriptorDigest: "sha256:" + strings.Repeat("a", 64),
		ActionID:         "grpc-svc.item.get",
		ResourceType:     "item",
		ResourceID:       "default",
		MaxMessageBytes:  4096,
	}
	var err error
	cap.ContractDigest, err = grant.GRPCCapabilityContractDigest(cap)
	if err != nil {
		t.Fatal(err)
	}
	stage := grant.StageGRPCCapabilityGeneration{
		SchemaVersion: 1,
		Generation:    1,
		Capabilities:  []grant.GRPCCapability{cap},
	}
	stage.CatalogDigest, err = grant.GRPCCapabilityCatalogDigest("grpc-svc", stage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.service.StageGRPCCapabilityGenerationAdmin(t.Context(), "grpc-svc", stage); err != nil {
		t.Fatal(err)
	}
	if _, err := s.service.ActivateGRPCCapabilityGenerationAdmin(t.Context(), "grpc-svc", grant.ActivateGRPCCapabilityGeneration{TargetGeneration: 1, TargetCatalogDigest: stage.CatalogDigest}); err != nil {
		t.Fatal(err)
	}

	w = lifecycleCall(t, s, "GET", "/api/v1/admin/providers/grpc-svc/grpc-capability-active", "", "", true, 200)
	var got grant.AdminGRPCCapabilityCatalog
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal active gRPC catalog: %v", err)
	}
	if got.ProviderID != "grpc-svc" || got.Generation != 1 || got.CatalogDigest != stage.CatalogDigest || got.CapabilityCount != 1 || got.ActivatedAt == "" {
		t.Fatalf("unexpected active gRPC catalog: %+v", got)
	}

	// Admin gRPC read must still succeed even when the provider is disabled, and reject invalid providerId (422).
	lifecycleCall(t, s, "PATCH", "/api/v1/admin/providers/grpc-svc", `{"active":false}`, "", true, 200)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/grpc-svc/grpc-capability-active", "", "", true, 200)
	lifecycleCall(t, s, "GET", "/api/v1/admin/providers/bad$id/grpc-capability-active", "", "", true, 422)

	// 4. Learner mode must fail closed with 503 on all 3 voter-only GET routes.
	learner := New(s.service, true)
	lifecycleCall(t, learner, "GET", "/api/v1/admin/delegation-clients", "", "", true, 503)
	lifecycleCall(t, learner, "GET", "/api/v1/orgs/owner/delegations", "", "owner", false, 503)
	lifecycleCall(t, learner, "GET", "/api/v1/admin/providers/grpc-svc/grpc-capability-active", "", "", true, 503)
}
