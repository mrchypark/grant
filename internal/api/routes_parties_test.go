package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mrchypark/grant/internal/grant"
)

func TestPartiesAndOrganizationPartyLinksHTTP(t *testing.T) {
	s := managementTestServer(t)

	// 1. Create two parties via master admin API.
	w := lifecycleCall(t, s, "POST", "/api/v1/admin/parties", `{"id":"party-1","businessNo":"123-45-67890","legalName":"Conalog Corp"}`, "", true, 201)
	var p1 grant.Party
	if err := json.Unmarshal(w.Body.Bytes(), &p1); err != nil {
		t.Fatal(err)
	}
	if p1.ID != "party-1" || p1.BusinessNo != "123-45-67890" || p1.LegalName != "Conalog Corp" || !p1.Active {
		t.Fatalf("unexpected created party: %+v", p1)
	}

	// Duplicate businessNo must return 409; oversized field must return 400.
	lifecycleCall(t, s, "POST", "/api/v1/admin/parties", `{"id":"party-dup","businessNo":"123-45-67890","legalName":"Dup Corp"}`, "", true, 409)
	oversized := `{"id":"party-big","businessNo":"` + strings.Repeat("9", 65) + `","legalName":"Big Corp"}`
	lifecycleCall(t, s, "POST", "/api/v1/admin/parties", oversized, "", true, 400)

	// Create inactive party-2.
	lifecycleCall(t, s, "POST", "/api/v1/admin/parties", `{"id":"party-2","businessNo":"987-65-43210","legalName":"Inactive Corp","active":false}`, "", true, 201)

	// List, get, and nonexistent 404.
	w = lifecycleCall(t, s, "GET", "/api/v1/admin/parties", "", "", true, 200)
	var list []grant.Party
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 2 {
		t.Fatalf("expected 2 parties, got %+v err=%v", list, err)
	}
	w = lifecycleCall(t, s, "GET", "/api/v1/admin/parties/party-1", "", "", true, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &p1); err != nil || p1.ID != "party-1" {
		t.Fatalf("get party-1: %+v err=%v", p1, err)
	}
	lifecycleCall(t, s, "GET", "/api/v1/admin/parties/missing", "", "", true, 404)

	// Patch validations: empty 400, explicit null 422, nonexistent with duplicate businessNo 404, duplicate businessNo 409.
	lifecycleCall(t, s, "PATCH", "/api/v1/admin/parties/party-1", `{}`, "", true, 400)
	lifecycleCall(t, s, "PATCH", "/api/v1/admin/parties/party-1", `{"legalName":null}`, "", true, 422)
	lifecycleCall(t, s, "PATCH", "/api/v1/admin/parties/missing", `{"businessNo":"123-45-67890"}`, "", true, 404)
	lifecycleCall(t, s, "PATCH", "/api/v1/admin/parties/party-2", `{"businessNo":"123-45-67890"}`, "", true, 409)

	// Patch party-1 legalName.
	w = lifecycleCall(t, s, "PATCH", "/api/v1/admin/parties/party-1", `{"legalName":"Conalog Co., Ltd."}`, "", true, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &p1); err != nil || p1.LegalName != "Conalog Co., Ltd." {
		t.Fatalf("patch party-1: %+v err=%v", p1, err)
	}

	// Non-master org user cannot call admin party or admin party-link mutation routes (403).
	lifecycleCall(t, s, "GET", "/api/v1/admin/parties", "", "owner", false, 403)
	lifecycleCall(t, s, "PUT", "/api/v1/admin/orgs/owner/party-links/legal", `{"partyId":"party-1"}`, "owner", false, 403)
	lifecycleCall(t, s, "DELETE", "/api/v1/admin/orgs/owner/party-links/legal", "", "owner", false, 403)

	// 2. Link party-1 as legal party for organization "owner" via platform admin route.
	w = lifecycleCall(t, s, "PUT", "/api/v1/admin/orgs/owner/party-links/legal", `{"partyId":"party-1"}`, "", true, 200)
	var link grant.OrganizationPartyLink
	if err := json.Unmarshal(w.Body.Bytes(), &link); err != nil || link.PartyID != "party-1" || link.RelationType != "legal" {
		t.Fatalf("upsert legal link: %+v err=%v", link, err)
	}

	// Deactivating party-1 while linked to active org "owner" must fail with 409.
	lifecycleCall(t, s, "PATCH", "/api/v1/admin/parties/party-1", `{"active":false}`, "", true, 409)

	// Linking inactive party-2 -> 409; nonexistent party -> 404; invalid relationType -> 400.
	lifecycleCall(t, s, "PUT", "/api/v1/admin/orgs/owner/party-links/billing", `{"partyId":"party-2"}`, "", true, 409)
	lifecycleCall(t, s, "PUT", "/api/v1/admin/orgs/owner/party-links/billing", `{"partyId":"missing"}`, "", true, 404)
	lifecycleCall(t, s, "PUT", "/api/v1/admin/orgs/owner/party-links/invalid", `{"partyId":"party-1"}`, "", true, 400)

	// Activate party-2 and link as billing party.
	lifecycleCall(t, s, "PATCH", "/api/v1/admin/parties/party-2", `{"active":true}`, "", true, 200)
	lifecycleCall(t, s, "PUT", "/api/v1/admin/orgs/owner/party-links/billing", `{"partyId":"party-2"}`, "", true, 200)

	// Org user can list organization party links (both legal and billing).
	w = lifecycleCall(t, s, "GET", "/api/v1/orgs/owner/party-links", "", "owner", false, 200)
	var links []grant.OrganizationPartyLink
	if err := json.Unmarshal(w.Body.Bytes(), &links); err != nil || len(links) != 2 {
		t.Fatalf("list party-links: %+v err=%v", links, err)
	}

	// GET /api/v1/orgs, GET /api/v1/orgs/owner, and PATCH /api/v1/orgs/owner all expose partyId="party-1".
	w = lifecycleCall(t, s, "GET", "/api/v1/orgs", "", "owner", false, 200)
	var orgs []grant.Organization
	if err := json.Unmarshal(w.Body.Bytes(), &orgs); err != nil || len(orgs) == 0 {
		t.Fatalf("GET /api/v1/orgs: %+v err=%v", orgs, err)
	}
	foundOwnerOrg := false
	for _, o := range orgs {
		if o.ID == "owner" {
			foundOwnerOrg = true
			if o.PartyID == nil || *o.PartyID != "party-1" {
				t.Fatalf("GET /api/v1/orgs missing partyId=party-1: %+v", o)
			}
		}
	}
	if !foundOwnerOrg {
		t.Fatal("owner org missing from GET /api/v1/orgs")
	}

	w = lifecycleCall(t, s, "GET", "/api/v1/orgs/owner", "", "owner", false, 200)
	var org grant.Organization
	if err := json.Unmarshal(w.Body.Bytes(), &org); err != nil || org.PartyID == nil || *org.PartyID != "party-1" {
		t.Fatalf("GET /api/v1/orgs/owner expected partyId=party-1, got %+v err=%v", org, err)
	}

	w = lifecycleCall(t, s, "PATCH", "/api/v1/orgs/owner", `{"name":"Owner Renamed"}`, "owner", false, 200)
	var patchedOrg grant.Organization
	if err := json.Unmarshal(w.Body.Bytes(), &patchedOrg); err != nil || patchedOrg.PartyID == nil || *patchedOrg.PartyID != "party-1" {
		t.Fatalf("PATCH /api/v1/orgs/owner expected partyId=party-1, got %+v err=%v", patchedOrg, err)
	}

	// Delete legal link, verify 404 on second delete, 400 on invalid relationType, and partyId=nil.
	lifecycleCall(t, s, "DELETE", "/api/v1/admin/orgs/owner/party-links/legal", "", "", true, 204)
	lifecycleCall(t, s, "DELETE", "/api/v1/admin/orgs/owner/party-links/legal", "", "", true, 404)
	lifecycleCall(t, s, "DELETE", "/api/v1/admin/orgs/owner/party-links/invalid", "", "", true, 400)
	w = lifecycleCall(t, s, "GET", "/api/v1/orgs/owner", "", "owner", false, 200)
	var orgAfter grant.Organization
	if err := json.Unmarshal(w.Body.Bytes(), &orgAfter); err != nil || orgAfter.PartyID != nil {
		t.Fatalf("expected org.partyId=nil after delete, got %+v err=%v", orgAfter, err)
	}

	// Now that party-1 has no active org links, deactivating it succeeds.
	lifecycleCall(t, s, "PATCH", "/api/v1/admin/parties/party-1", `{"active":false}`, "", true, 200)
}
